import express from 'express';
import path from 'path';
import { requestIdMiddleware } from './server/middleware/requestId.ts';
import { apiBurstRateLimitMiddleware } from './server/middleware/rateLimiter.ts';
import { errorHandlerMiddleware } from './server/middleware/errorHandler.ts';
import rootRouter from './server/routes/index.ts';
import { expressAuditForwarder, expressD1Adapter } from './server/routes/adminSecurity.routes.ts';
import { HoneypotWorker } from './src/security/honeypotWorker.ts';
import { auditRepository } from './server/repositories/audit.repository.ts';
import { CONFIG } from './server/config/env.ts';
import { logger } from './server/utils/logger.ts';

const app = express();
const PORT = CONFIG.PORT;

// Standard payload parsing with size boundary
app.use(express.json({ limit: CONFIG.MAX_PAYLOAD_BYTES }));
app.use(express.urlencoded({ extended: true, limit: CONFIG.MAX_PAYLOAD_BYTES }));

// Strict CORS & Origin Defense
app.use((req, res, next) => {
  const origin = req.headers.origin as string;
  const host = req.headers.host;
  const isTrusted = origin && (
    CONFIG.TRUSTED_ORIGINS.some(to => to.toLowerCase() === origin.toLowerCase()) ||
    (host && origin.includes(host)) ||
    origin.endsWith('.run.app') ||
    origin.endsWith('.google.com') ||
    origin.endsWith('.googleusercontent.com') ||
    origin.endsWith('.aistudio.google.com') ||
    origin.includes('localhost') ||
    origin.includes('127.0.0.1')
  );

  if (isTrusted) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Vary', 'Origin');
  } else if (!origin) {
    // Local / CLI non-browser direct calls or same-origin requests
    res.header('Vary', 'Origin');
  }

  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Request-ID, X-Simulate-Fault, X-Gmail-Access-Token, X-Admin-Session-ID, Cf-Access-Jwt-Assertion');
  res.header('Access-Control-Expose-Headers', 'X-Verification-Latency-MS, X-Security-Verification-Duration-MS, Server-Timing, X-Verification-Decision, X-Verification-Risk-Score, X-Request-ID, X-Verification-Trace-ID');
  res.header('X-Content-Type-Options', 'nosniff');
  res.header('X-Frame-Options', 'SAMEORIGIN');

  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  next();
});

// Request Tracing & Correlation ID Injection
app.use(requestIdMiddleware);

// HoneypotWorker: Monitor decoy paths and enforce temporary IP blocks without exposing secrets
app.use(async (req, res, next) => {
  try {
    const reqPath = (req.path || '/').toLowerCase();
    const clientIp = (
      (typeof req.headers['x-forwarded-for'] === 'string' && req.headers['x-forwarded-for'].split(',')[0]?.trim()) ||
      req.ip ||
      '127.0.0.1'
    );

    if (HoneypotWorker.isDecoyPath(reqPath)) {
      const trapped = await HoneypotWorker.handleDecoyHit({
        db: expressD1Adapter,
        path: reqPath,
        method: req.method,
        sourceIp: clientIp,
        userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null,
        headersSummary: {
          host: String(req.headers.host || ''),
          referer: String(req.headers.referer || '')
        },
        forwardMainAudit: expressAuditForwarder,
        notifySse: (ev) => auditRepository.broadcast(ev)
      });
      return res.status(trapped.status).json(trapped.body);
    }

    // Controlled IP block check (skips admin security telemetry routes so Admin can inspect blocked IPs, and skips loopback unless forwarded IP is blocked)
    const isLoopback = clientIp === '127.0.0.1' || clientIp === '::1' || clientIp === '::ffff:127.0.0.1';
    if (!isLoopback && !reqPath.startsWith('/api/admin/')) {
      const ipStatus = await HoneypotWorker.isIpBlocked(expressD1Adapter, clientIp);
      if (ipStatus.blocked) {
        return res.status(403).json({
          error: 'Forbidden',
          code: 'EDGE_IP_TEMP_BLOCKED',
          blockedUntil: ipStatus.blockedUntil
        });
      }
    }
    next();
  } catch {
    next();
  }
});

// API Burst Rate Limiting
app.use('/api', apiBurstRateLimitMiddleware);

// Enforce non-HTML content defaults & strict JSON error guards on /api routes
// (SSE /realtime/stream, CSV security-report export, and /oauth/gmail/callback* popup intentionally set their own MIME types)
app.use('/api', (req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');

  const reqPath = (req.path || '').toLowerCase();
  const allowsNonJson =
    reqPath === '/realtime/stream' ||
    reqPath === '/v1/realtime/stream' ||
    reqPath.startsWith('/oauth/gmail/callback') ||
    (reqPath === '/system/security-report' && String(req.query?.format || '').toLowerCase() === 'csv');

  if (!allowsNonJson) {
    const origSend = res.send.bind(res);
    res.send = ((body?: any) => {
      const currentType = String(res.getHeader('Content-Type') || '').toLowerCase();
      if (typeof body === 'string' && /^\s*<(?:!doctype|html)\b/i.test(body)) {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        if (res.statusCode < 400) {
          res.status(500);
        }
        return origSend(
          JSON.stringify({
            success: false,
            errorCode: 'API_HTML_RESPONSE_BLOCKED',
            error: `Blocked unexpected HTML payload on API route ${req.method} ${req.originalUrl}.`
          })
        );
      }
      if (!currentType) {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
      }
      return origSend(body);
    }) as any;

    if (!res.getHeader('Content-Type')) {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
    }
  }

  next();
});

// Mount Master API Routing (/api and /api/v1)
app.use('/api', rootRouter);
app.use('/api', (req, res) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(404).json({
    success: false,
    errorCode: 'API_ROUTE_NOT_FOUND',
    error: `API endpoint not found: ${req.method} ${req.originalUrl}`
  });
});

// Centralized Fail-Closed Error Handling Middleware
app.use(errorHandlerMiddleware);

// Defense-in-depth guard: NEVER allow any /api path to fall through into Vite SPA HTML or static files
app.use((req, res, next) => {
  if (req.path === '/api' || req.path.startsWith('/api/')) {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    return res.status(404).json({
      success: false,
      errorCode: 'API_ROUTE_NOT_FOUND',
      error: `API endpoint not found: ${req.method} ${req.originalUrl}`
    });
  }
  next();
});

// Block exposure of archives, SQLite databases, environment files, migrations, and server internals
app.use((req, res, next) => {
  const reqPath = (req.path || '').toLowerCase();
  if (
    reqPath.endsWith('.zip') ||
    reqPath.endsWith('.tar') ||
    reqPath.endsWith('.gz') ||
    reqPath.endsWith('.sqlite') ||
    reqPath.endsWith('.db') ||
    reqPath.includes('/.env') ||
    reqPath.startsWith('/archive') ||
    reqPath.startsWith('/migrations') ||
    reqPath.startsWith('/server')
  ) {
    return res.status(404).json({ error: 'Not Found' });
  }
  next();
});

// Vite middleware & Static Serving
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        watch: null,
      },
      appType: 'spa',
    });
    app.use((req, res, next) => {
      if (req.path === '/api' || req.path.startsWith('/api/')) {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        return res.status(404).json({
          success: false,
          errorCode: 'API_ROUTE_NOT_FOUND',
          error: `API endpoint not found: ${req.method} ${req.originalUrl}`
        });
      }
      return vite.middlewares(req, res, next);
    });
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      if (req.path === '/api' || req.path.startsWith('/api/')) {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        return res.status(404).json({
          success: false,
          errorCode: 'API_ROUTE_NOT_FOUND',
          error: `API endpoint not found: ${req.method} ${req.originalUrl}`
        });
      }
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    logger.info('SERVER_STARTUP', `Serverless Security Verification Framework running on port ${PORT}`);
  });
}

startServer();
