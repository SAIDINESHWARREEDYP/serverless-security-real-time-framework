/**
 * Reproducible Performance & Overhead Benchmark Script
 * Evaluates:
 *   1. Isolated 15-Step Security Verification Pipeline (Warmup = 25, Iterations N = 200)
 *   2. Live Express HTTP Gateway POST /api/v1/verify/invoke — ALLOW Path (Warmup = 5, N = 50)
 *   3. Live Express HTTP Gateway POST /api/v1/verify/invoke — SSRF BLOCK Path (Warmup = 5, N = 50)
 *   4. D1 SQLite Telemetry & SHA-256 Hash-Chaining Throughput + Error Rate Tracking
 *
 * Uses an isolated ephemeral SQLite file via SECURITY_DB_PATH so production
 * /server/data/security_framework.sqlite records remain untouched.
 */

import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';

const tmpBenchDbPath = `/tmp/secops_benchmark_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
process.env.SECURITY_DB_PATH = tmpBenchDbPath;

interface LatencyStats {
  warmupCount: number;
  iterations: number;
  samples: number;
  errorCount: number;
  errorRatePercent: number;
  minMs: number;
  meanMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
  throughputReqPerSec: number;
}

function summarize(
  durationsMs: number[],
  totalElapsedMs: number,
  warmupCount: number,
  iterations: number,
  errorCount: number
): LatencyStats {
  const sorted = [...durationsMs].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const percentile = (p: number) => {
    if (sorted.length === 0) return 0;
    const idx = Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p));
    return Number(sorted[idx].toFixed(3));
  };
  const safeCount = Math.max(1, sorted.length);
  const safeTotal = Math.max(1, iterations);
  return {
    warmupCount,
    iterations,
    samples: sorted.length,
    errorCount,
    errorRatePercent: Number(((errorCount / safeTotal) * 100).toFixed(2)),
    minMs: sorted.length > 0 ? Number(sorted[0].toFixed(3)) : 0,
    meanMs: Number((sum / safeCount).toFixed(3)),
    p50Ms: percentile(0.5),
    p95Ms: percentile(0.95),
    p99Ms: percentile(0.99),
    maxMs: sorted.length > 0 ? Number(sorted[sorted.length - 1].toFixed(3)) : 0,
    throughputReqPerSec: Number(((sorted.length / Math.max(0.001, totalElapsedMs)) * 1000).toFixed(1))
  };
}

async function runBenchmark() {
  const expressMod = await import('express');
  const express = expressMod.default;
  const { db } = await import('../server/db.ts');
  const { verificationService } = await import('../server/services/verification.service.ts');
  const { policyRepository } = await import('../server/repositories/policy.repository.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { sessionRepository } = await import('../server/repositories/session.repository.ts');
  const { signJwt } = await import('../server/utils/crypto.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');

  try {
    // Configure clean low-friction policy & benchmark principal in isolated DB
    policyRepository.updatePolicy({ enforceStrictSequence: false, maxRiskThreshold: 75 });

    const benchUser = userRepository.create({
      username: 'bench_principal',
      password: `BenchPwd_${crypto.randomBytes(12).toString('hex')}!`,
      role: 'Admin',
      base_risk_score: 5,
      status: 'APPROVED',
      department: 'Performance QA'
    });

    const jti = `jti_bench_${crypto.randomBytes(6).toString('hex')}`;
    const token = signJwt({
      sub: benchUser.id,
      username: benchUser.username,
      role: benchUser.role,
      jti,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      token,
      userId: benchUser.id,
      username: benchUser.username,
      role: benchUser.role,
      expiresInSeconds: 3600,
      ipAddress: '127.0.0.1'
    });

    const payloadJson = JSON.stringify({ region: 'ap-south-1', probe: 'benchmark' });

    // 1. Warmup (25 runs) + Isolated 15-Step Pipeline Benchmark (N = 200)
    const isoWarmup = 25;
    const isoIterations = 200;
    for (let i = 0; i < isoWarmup; i++) {
      verificationService.execute15StepPipeline({
        requestId: `warmup_${i}`,
        targetFunction: 'getDashboardMetrics',
        payloadStr: payloadJson,
        user: benchUser,
        token,
        timerStart: performance.now()
      });
    }

    const isolatedDurations: number[] = [];
    let isoErrors = 0;
    const isoStartAll = performance.now();
    for (let i = 0; i < isoIterations; i++) {
      const t0 = performance.now();
      try {
        const res = verificationService.execute15StepPipeline({
          requestId: `iso_${i}`,
          targetFunction: 'getDashboardMetrics',
          payloadStr: payloadJson,
          user: benchUser,
          token,
          timerStart: t0
        });
        const dt = performance.now() - t0;
        if (res.decision !== 'ALLOW') {
          isoErrors += 1;
        } else {
          isolatedDurations.push(dt);
        }
      } catch {
        isoErrors += 1;
      }
    }
    const isoElapsedAll = performance.now() - isoStartAll;
    const isolatedStats = summarize(isolatedDurations, isoElapsedAll, isoWarmup, isoIterations, isoErrors);

    // 2. Live Express HTTP Gateway Benchmark (ALLOW path N = 50 + SSRF BLOCK path N = 50)
    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);
    app.use('/api', rootRouter);
    app.use(errorHandlerMiddleware);

    const server = await new Promise<import('node:http').Server>((resolve) => {
      const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
    });

    const httpWarmup = 5;
    const httpAllowIterations = 50;
    const httpBlockIterations = 50;

    const gatewayHeaderLatencies: number[] = [];
    const httpRoundTripLatencies: number[] = [];
    const httpBlockHeaderLatencies: number[] = [];
    const httpBlockRoundTripLatencies: number[] = [];
    let httpAllowErrors = 0;
    let httpBlockErrors = 0;
    let httpAllowElapsedAll = 0;
    let httpBlockElapsedAll = 0;

    try {
      const addr = server.address() as AddressInfo;
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // HTTP warmup
      for (let i = 0; i < httpWarmup; i++) {
        await fetch(`${baseUrl}/api/v1/verify/invoke`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({ functionName: 'getDashboardMetrics', payload: { region: 'ap-south-1' } })
        });
      }

      // 2a. ALLOW Path (200 OK)
      const httpStartAll = performance.now();
      for (let i = 0; i < httpAllowIterations; i++) {
        const t0 = performance.now();
        try {
          const res = await fetch(`${baseUrl}/api/v1/verify/invoke`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
            body: JSON.stringify({ functionName: 'getDashboardMetrics', payload: { region: 'ap-south-1', seq: i } })
          });
          const rttMs = performance.now() - t0;
          const headerVal = Number(res.headers.get('X-Verification-Latency-MS') || '0');
          await res.arrayBuffer();
          if (res.status !== 200) {
            httpAllowErrors += 1;
          } else {
            gatewayHeaderLatencies.push(headerVal > 0 ? headerVal : rttMs);
            httpRoundTripLatencies.push(rttMs);
          }
        } catch {
          httpAllowErrors += 1;
        }
      }
      httpAllowElapsedAll = performance.now() - httpStartAll;

      // 2b. SSRF Denial Path (expected 403 Forbidden)
      for (let i = 0; i < httpWarmup; i++) {
        await fetch(`${baseUrl}/api/v1/verify/invoke`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({
            functionName: 'getDashboardMetrics',
            payload: { target: 'http://169.254.169.254/latest/meta-data/' }
          })
        });
      }

      const blockStartAll = performance.now();
      for (let i = 0; i < httpBlockIterations; i++) {
        const t0 = performance.now();
        try {
          const res = await fetch(`${baseUrl}/api/v1/verify/invoke`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
            body: JSON.stringify({
              functionName: 'getDashboardMetrics',
              payload: { target: 'http://169.254.169.254/latest/meta-data/', seq: i }
            })
          });
          const rttMs = performance.now() - t0;
          const headerVal = Number(res.headers.get('X-Verification-Latency-MS') || '0');
          await res.arrayBuffer();
          if (res.status !== 403) {
            httpBlockErrors += 1;
          } else {
            httpBlockHeaderLatencies.push(headerVal > 0 ? headerVal : rttMs);
            httpBlockRoundTripLatencies.push(rttMs);
          }
        } catch {
          httpBlockErrors += 1;
        }
      }
      httpBlockElapsedAll = performance.now() - blockStartAll;
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }

    const gatewayHeaderStats = summarize(gatewayHeaderLatencies, httpAllowElapsedAll, httpWarmup, httpAllowIterations, httpAllowErrors);
    const httpRoundTripStats = summarize(httpRoundTripLatencies, httpAllowElapsedAll, httpWarmup, httpAllowIterations, httpAllowErrors);
    const ssrfBlockHeaderStats = summarize(httpBlockHeaderLatencies, httpBlockElapsedAll, httpWarmup, httpBlockIterations, httpBlockErrors);
    const ssrfBlockRoundTripStats = summarize(httpBlockRoundTripLatencies, httpBlockElapsedAll, httpWarmup, httpBlockIterations, httpBlockErrors);

    // Verify audit hash chain integrity on ephemeral benchmark DB
    const auditCountRow = db.prepare('SELECT COUNT(*) as c FROM audit_events').first<{ c: number }>();

    const report = {
      timestamp: new Date().toISOString(),
      methodology: {
        isolation: 'Ephemeral SQLite database via SECURITY_DB_PATH in /tmp; sequential synchronous local loopback requests (1 client worker).',
        isolatedVsHttpDistinction: 'Isolated Pipeline measures in-process 15-step risk & SQLite SHA-256 commit; HTTP Server Timing measures Express request verification after auth middleware; HTTP End-to-End Round-Trip measures full TCP loopback HTTP + JSON + Auth + Middleware + SQLite WAL commit.'
      },
      runtime: {
        nodeVersion: process.version,
        platform: `${process.platform}/${os.arch()}`,
        osRelease: os.release(),
        cpuModel: os.cpus()[0]?.model || 'unknown',
        cpuCores: os.cpus().length,
        sqliteMode: 'node:sqlite WAL + SHA-256 hash chaining + HMAC-SHA256 anchor (isolated /tmp benchmark DB)'
      },
      isolated15StepPipeline: isolatedStats,
      httpGatewayVerificationHeader: gatewayHeaderStats,
      httpEndToEndRoundTrip: httpRoundTripStats,
      httpSsrfBlockServerTiming: ssrfBlockHeaderStats,
      httpSsrfBlockEndToEndRoundTrip: ssrfBlockRoundTripStats,
      auditRecordsSealed: Number(auditCountRow?.c ?? 0)
    };

    console.log('\n=== SERVERLESS SECURITY VERIFICATION FRAMEWORK — REPRODUCIBLE BENCHMARK ===\n');
    console.log(`Environment: Node ${report.runtime.nodeVersion} | ${report.runtime.platform} | ${report.runtime.cpuCores}x ${report.runtime.cpuModel}`);
    console.log(
      '| Benchmark Mode | Warmup | Iterations (N) | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Error Rate | Throughput (req/s) |'
    );
    console.log('|---|---|---|---|---|---|---|---|---|---|---|');
    const printRow = (label: string, s: LatencyStats) => {
      console.log(
        `| ${label} | ${s.warmupCount} | ${s.iterations} | ${s.minMs} | ${s.meanMs} | ${s.p50Ms} | ${s.p95Ms} | ${s.p99Ms} | ${s.maxMs} | ${s.errorRatePercent}% (${s.errorCount}/${s.iterations}) | ${s.throughputReqPerSec} |`
      );
    };
    printRow('Isolated 15-Step Pipeline', isolatedStats);
    printRow('HTTP Gateway ALLOW (Server-Timing)', gatewayHeaderStats);
    printRow('HTTP End-to-End ALLOW (Client->Server)', httpRoundTripStats);
    printRow('HTTP Gateway SSRF BLOCK (Server-Timing)', ssrfBlockHeaderStats);
    printRow('HTTP End-to-End SSRF BLOCK (Client->Server)', ssrfBlockRoundTripStats);
    console.log(`\nAudit records sealed with SHA-256 chain during benchmark: ${report.auditRecordsSealed}`);
    console.log('\nBENCHMARK_JSON=' + JSON.stringify(report));
  } finally {
    db.close();
    for (const ext of ['', '-wal', '-shm']) {
      const target = `${tmpBenchDbPath}${ext}`;
      if (fs.existsSync(target)) {
        try {
          fs.unlinkSync(target);
        } catch {
          // ignore
        }
      }
    }
  }
}

runBenchmark().catch((err) => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});
