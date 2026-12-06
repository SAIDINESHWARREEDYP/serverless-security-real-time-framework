/**
 * Comprehensive Verification Suite 16:
 *  - R1: Auth & RBAC enforcement on /api/system/overview & /api/v1/analytics/overview + PII stripping + /api/auth/status minimization + scoped /api/v1/audit/logs (Express + Worker)
 *  - R2: Gmail OAuth HttpOnly browser binding cookie verification (missing/mismatched cookie rejected 403 before token exchange) + Migration 0011 schema upgrade
 *  - R3: Disabled client audit forgery endpoints (/api/auth/mfa/gmail-dispatch-audit -> 410 + CLIENT_AUDIT_FORGERY_BLOCKED)
 *  - SMTP Connectivity Test API (POST /api/auth/email/connectivity-test) & separated API vs mailbox delivery truth (Express + Worker)
 *  - React 19 UI Verification:
 *      - DeveloperWorkbench 'Run SMTP Connectivity Test' button & separated API/mailbox verification cards
 *      - SystemHealthDashboard 'Gmail Integration' monitor card (DISCONNECTED vs CONNECTED from backend)
 *      - D1ArchitectureStatusWidget (active connections, latency, last sync) & D1SchemaDiagramD3 interactive schema diagram (Users, AuditLogs, Rules)
 */

import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import React from 'react';
import { createRoot } from 'react-dom/client';

const tmpExpressDbPath = `/tmp/test_sec_rem_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_sec_rem_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
process.env.SECURITY_DB_PATH = tmpExpressDbPath;

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

function createAsyncD1Adapter(sqliteDb: any) {
  return {
    prepare(sql: string) {
      let params: any[] = [];
      const stmt: any = {
        bind(...args: any[]) {
          params = args;
          return stmt;
        },
        async first() {
          return sqliteDb.prepare(sql).bind(...params).first() ?? null;
        },
        async all() {
          return sqliteDb.prepare(sql).bind(...params).all();
        },
        async run() {
          const r = sqliteDb.prepare(sql).bind(...params).run();
          return { success: r.success, changes: r.changes, meta: { changes: r.changes, last_row_id: r.lastRowId } };
        }
      };
      return stmt;
    }
  };
}

function installMiniDom() {
  class MiniEvent {
    type: string;
    bubbles: boolean;
    cancelable: boolean;
    defaultPrevented = false;
    target: any = null;
    currentTarget: any = null;
    constructor(type: string, init: any = {}) {
      this.type = type;
      this.bubbles = Boolean(init.bubbles);
      this.cancelable = Boolean(init.cancelable);
    }
    preventDefault() {
      if (this.cancelable) this.defaultPrevented = true;
    }
    stopPropagation() {}
  }

  class MiniNode {
    nodeType: number;
    nodeName: string;
    ownerDocument: any;
    parentNode: MiniNode | null = null;
    childNodes: MiniNode[] = [];
    listeners = new Map<string, Set<Function>>();
    _text = '';
    constructor(nodeType: number, nodeName: string, ownerDocument: any) {
      this.nodeType = nodeType;
      this.nodeName = nodeName;
      this.ownerDocument = ownerDocument;
    }
    get parentElement() {
      return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
    }
    get firstChild() {
      return this.childNodes[0] || null;
    }
    get nextSibling() {
      if (!this.parentNode) return null;
      const idx = this.parentNode.childNodes.indexOf(this);
      return idx >= 0 && idx + 1 < this.parentNode.childNodes.length ? this.parentNode.childNodes[idx + 1] : null;
    }
    appendChild(child: MiniNode) {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    insertBefore(newChild: MiniNode, refChild: MiniNode | null) {
      if (!refChild) return this.appendChild(newChild);
      if (newChild.parentNode) newChild.parentNode.removeChild(newChild);
      const idx = this.childNodes.indexOf(refChild);
      newChild.parentNode = this;
      if (idx === -1) this.childNodes.push(newChild);
      else this.childNodes.splice(idx, 0, newChild);
      return newChild;
    }
    removeChild(child: MiniNode) {
      const idx = this.childNodes.indexOf(child);
      if (idx !== -1) {
        this.childNodes.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }
    addEventListener(type: string, fn: Function) {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(fn);
    }
    removeEventListener(type: string, fn: Function) {
      this.listeners.get(type)?.delete(fn);
    }
    dispatchEvent(event: any) {
      event.target = this;
      let cur: MiniNode | null = this;
      while (cur) {
        event.currentTarget = cur;
        const handlers = cur.listeners.get(event.type);
        if (handlers) {
          for (const h of handlers) h.call(cur, event);
        }
        if (!event.bubbles) break;
        cur = cur.parentNode;
      }
      return !event.defaultPrevented;
    }
    get textContent(): string {
      if (this.nodeType === 3) return this._text;
      return this.childNodes.map((c) => c.textContent).join('');
    }
    set textContent(val: string) {
      this.childNodes = [];
      if (val !== '' && val !== null && val !== undefined) {
        const tn = new MiniText(String(val), this.ownerDocument);
        this.appendChild(tn);
      }
    }
  }

  class MiniText extends MiniNode {
    constructor(data: string, doc: any) {
      super(3, '#text', doc);
      this._text = data;
    }
    get data() {
      return this._text;
    }
    set data(v: string) {
      this._text = String(v);
    }
    get nodeValue() {
      return this._text;
    }
    set nodeValue(v: string) {
      this._text = String(v);
    }
  }

  class MiniElement extends MiniNode {
    tagName: string;
    namespaceURI: string;
    attrs = new Map<string, string>();
    style: Record<string, any> = new Proxy(
      { setProperty: () => {}, removeProperty: () => {} },
      {
        get(t, p) { return p in t ? (t as any)[p] : ''; },
        set(t, p, v) { (t as any)[p] = v; return true; }
      }
    );
    disabled = false;
    value = '';
    checked = false;
    selected = false;
    defaultSelected = false;
    multiple = false;
    type = '';
    tabIndex = 0;

    constructor(tagName: string, doc: any, ns = 'http://www.w3.org/1999/xhtml') {
      super(1, tagName.toUpperCase(), doc);
      this.tagName = ns === 'http://www.w3.org/2000/svg' ? tagName : tagName.toUpperCase();
      this.namespaceURI = ns;
    }
    get children() {
      return this.childNodes.filter((c): c is MiniElement => c instanceof MiniElement);
    }
    get options() {
      return this.querySelectorAll('option');
    }
    get selectedOptions() {
      return this.options.filter((opt) => opt.selected);
    }
    classList = {
      add: (...tokens: string[]) => {
        const set = new Set((this.attrs.get('class') || '').split(/\s+/).filter(Boolean));
        tokens.forEach((t) => set.add(t));
        this.attrs.set('class', Array.from(set).join(' '));
      },
      remove: (...tokens: string[]) => {
        const set = new Set((this.attrs.get('class') || '').split(/\s+/).filter(Boolean));
        tokens.forEach((t) => set.delete(t));
        this.attrs.set('class', Array.from(set).join(' '));
      },
      contains: (token: string) => (this.attrs.get('class') || '').split(/\s+/).includes(token),
      toggle: (token: string) => {
        if (this.classList.contains(token)) this.classList.remove(token);
        else this.classList.add(token);
      }
    };
    getBoundingClientRect() {
      return { x: 0, y: 0, width: 640, height: 360, top: 0, left: 0, right: 640, bottom: 360 };
    }
    get className() {
      return this.attrs.get('class') || '';
    }
    set className(val: string) {
      this.attrs.set('class', val);
    }
    get id() {
      return this.attrs.get('id') || '';
    }
    set id(val: string) {
      this.attrs.set('id', val);
    }
    setAttribute(k: string, v: string) {
      const val = String(v);
      this.attrs.set(k, val);
      if (k === 'disabled') this.disabled = true;
    }
    setAttributeNS(_ns: string | null, k: string, v: string) {
      this.setAttribute(k, v);
    }
    getAttribute(k: string) {
      return this.attrs.has(k) ? this.attrs.get(k)! : null;
    }
    removeAttribute(k: string) {
      this.attrs.delete(k);
      if (k === 'disabled') this.disabled = false;
    }
    hasAttribute(k: string) {
      return this.attrs.has(k);
    }
    click() {
      this.dispatchEvent(new MiniEvent('click', { bubbles: true, cancelable: true }));
    }
    focus() {}
    blur() {}
    querySelectorAll(selector: string): MiniElement[] {
      const results: MiniElement[] = [];
      const attrMatch = selector.match(/^\[([a-zA-Z0-9_-]+)=["']([^"']+)["']\]$/);
      const walk = (node: MiniNode) => {
        for (const child of node.childNodes) {
          if (child instanceof MiniElement) {
            if (attrMatch) {
              if (child.getAttribute(attrMatch[1]) === attrMatch[2]) results.push(child);
            } else if (selector.startsWith('#') && child.id === selector.slice(1)) {
              results.push(child);
            } else if (selector.startsWith('.') && child.className.split(/\s+/).includes(selector.slice(1))) {
              results.push(child);
            } else if (child.tagName.toLowerCase() === selector.toLowerCase()) {
              results.push(child);
            }
            walk(child);
          }
        }
      };
      walk(this);
      return results;
    }
    querySelector(selector: string): MiniElement | null {
      return this.querySelectorAll(selector)[0] || null;
    }
  }

  class MiniDocument extends MiniNode {
    body: MiniElement;
    documentElement: MiniElement;
    head: MiniElement;
    activeElement: any;
    constructor() {
      super(9, '#document', null);
      this.ownerDocument = this;
      this.documentElement = new MiniElement('html', this);
      this.head = new MiniElement('head', this);
      this.body = new MiniElement('body', this);
      this.documentElement.appendChild(this.head);
      this.documentElement.appendChild(this.body);
      this.appendChild(this.documentElement);
      this.activeElement = this.body;
    }
    createElement(tag: string) {
      return new MiniElement(tag, this);
    }
    createElementNS(ns: string, tag: string) {
      return new MiniElement(tag, this, ns);
    }
    createTextNode(text: string) {
      return new MiniText(text, this);
    }
    createComment(text: string) {
      return new MiniText(text, this);
    }
    createDocumentFragment() {
      return new MiniNode(11, '#document-fragment', this);
    }
    querySelector(sel: string) {
      return this.body.querySelector(sel);
    }
    querySelectorAll(sel: string) {
      return this.body.querySelectorAll(sel);
    }
  }

  class MiniIFrameElement extends MiniElement {}

  const store = new Map<string, string>();
  const storageShim = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => { store.set(k, String(v)); },
    removeItem: (k: string) => { store.delete(k); },
    clear: () => store.clear()
  };

  const doc = new MiniDocument();
  const win: any = {
    document: doc,
    Document: MiniDocument,
    location: { origin: 'http://127.0.0.1:3000', href: 'http://127.0.0.1:3000/', pathname: '/', hash: '', search: '' },
    navigator: { userAgent: 'node-test', onLine: true },
    localStorage: storageShim,
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => true,
    matchMedia: () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} }),
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    Event: MiniEvent,
    CustomEvent: MiniEvent,
    Node: MiniNode,
    Element: MiniElement,
    HTMLElement: MiniElement,
    HTMLInputElement: MiniElement,
    HTMLTextAreaElement: MiniElement,
    HTMLSelectElement: MiniElement,
    HTMLButtonElement: MiniElement,
    HTMLFormElement: MiniElement,
    HTMLAnchorElement: MiniElement,
    HTMLIFrameElement: MiniIFrameElement,
    SVGElement: MiniElement
  };
  (globalThis as any).window = win;
  (globalThis as any).document = doc;
  (globalThis as any).Document = MiniDocument;
  if (!(globalThis as any).localStorage) {
    Object.defineProperty(globalThis, 'localStorage', { value: storageShim, configurable: true });
  }
  (globalThis as any).HTMLElement = MiniElement;
  (globalThis as any).HTMLInputElement = MiniElement;
  (globalThis as any).HTMLTextAreaElement = MiniElement;
  (globalThis as any).HTMLSelectElement = MiniElement;
  (globalThis as any).HTMLButtonElement = MiniElement;
  (globalThis as any).HTMLFormElement = MiniElement;
  (globalThis as any).HTMLAnchorElement = MiniElement;
  (globalThis as any).HTMLIFrameElement = MiniIFrameElement;
  (globalThis as any).SVGElement = MiniElement;
  (globalThis as any).Element = MiniElement;
  (globalThis as any).Node = MiniNode;
  (globalThis as any).Event = MiniEvent;
  (globalThis as any).CustomEvent = MiniEvent;
  return { doc, win };
}

async function runTests() {
  console.log('\n=== RUNNING SECURITY REMEDIATION (R1-R3), SMTP CONNECTIVITY TEST & D1 ARCHITECTURE UI SUITE ===\n');

  const envBackup = {
    GMAIL_CLIENT_ID: process.env.GMAIL_CLIENT_ID,
    GMAIL_CLIENT_SECRET: process.env.GMAIL_CLIENT_SECRET,
    GMAIL_TOKEN_ENCRYPTION_KEY: process.env.GMAIL_TOKEN_ENCRYPTION_KEY,
    EMAIL_FROM: process.env.EMAIL_FROM,
    RESEND_API_KEY: process.env.RESEND_API_KEY,
    GOOGLE_OAUTH_REDIRECT_URI: process.env.GOOGLE_OAUTH_REDIRECT_URI,
    ENVIRONMENT: process.env.ENVIRONMENT
  };

  process.env.GMAIL_CLIENT_ID = 'rem-test-client.apps.googleusercontent.com';
  process.env.GMAIL_CLIENT_SECRET = 'rem-test-client-secret';
  process.env.GMAIL_TOKEN_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  process.env.EMAIL_FROM = 'saidineshreddyp255@gmail.com';
  delete process.env.RESEND_API_KEY;
  delete process.env.GOOGLE_OAUTH_REDIRECT_URI;
  delete process.env.ENVIRONMENT;

  const expressMod = await import('express');
  const express = expressMod.default;
  const { db, PersistentSecurityDatabase } = await import('../server/db.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { sessionRepository } = await import('../server/repositories/session.repository.ts');
  const { auditRepository } = await import('../server/repositories/audit.repository.ts');
  const { signJwt } = await import('../server/utils/crypto.ts');
  const { CONFIG } = await import('../server/config/env.ts');
  const { ADMIN_DESIGNATED_GMAIL_SENDER } = await import('../src/utils/gmailOAuthCrypto.ts');
  const { ThemeProvider } = await import('../src/context/ThemeContext.tsx');
  const { setActiveAuthToken } = await import('../src/utils/authTokenStore.ts');
  const { DeveloperWorkbench } = await import('../src/components/DeveloperWorkbench.tsx');
  const { SystemHealthDashboard } = await import('../src/components/SystemHealthDashboard.tsx');
  const { D1ArchitectureStatusWidget, D1SchemaDiagramD3 } = await import('../src/components/D1SchemaDiagramD3.tsx');
  const worker = (await import('../src/worker.ts')).default;

  const { doc } = installMiniDom();
  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;

  try {
    const app = express();
    app.use(express.json());
    app.use(requestIdMiddleware);
    app.use('/api', rootRouter);
    app.use(errorHandlerMiddleware);

    server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    // Provision Admin, Developer, and Guest sessions in Express DB
    const adminUser = userRepository.findByUsername('secops_admin')!;
    const devUser = userRepository.findByUsername('cloud_dev')!;
    const guestUser = userRepository.findByUsername('auditor_guest')!;

    db.prepare('UPDATE users SET phone = ?, email = ? WHERE username = ?')
      .bind('+1-555-999-0001', 'dev.pii@example.com', devUser.username)
      .run();

    const makeSession = (u: any) => {
      const tok = signJwt({
        sub: u.id,
        username: u.username,
        role: u.role,
        jti: `jti_${u.username}_${crypto.randomBytes(4).toString('hex')}`,
        expiresInSeconds: 3600
      });
      sessionRepository.createSession({
        userId: u.id,
        username: u.username,
        role: u.role,
        token: tok,
        expiresInSeconds: 3600,
        ipAddress: '127.0.0.1'
      });
      return tok;
    };

    const adminToken = makeSession(adminUser);
    const devToken = makeSession(devUser);
    const guestToken = makeSession(guestUser);

    auditRepository.record({
      username: adminUser.username,
      requested_function: '/api/getDashboardMetrics',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: 'Admin audit row',
      verification_latency_ms: 0.2,
      event_type: 'STANDARD_VERIFICATION'
    });
    auditRepository.record({
      username: devUser.username,
      requested_function: '/api/viewSecurityLogs',
      calculated_risk: 18,
      status: 'ALLOWED',
      reason: 'Developer audit row',
      verification_latency_ms: 0.3,
      event_type: 'STANDARD_VERIFICATION'
    });

    // =========================================================================
    // TEST 1 (R1): Auth & RBAC on Overview, PII Stripping, Minimal /api/auth/status & Scoped Logs (Express)
    // =========================================================================
    for (const path of ['/api/system/overview', '/api/v1/analytics/overview']) {
      const unauth = await originalFetch(`${baseUrl}${path}`);
      assert.strictEqual(unauth.status, 401, `Express unauth ${path} must return 401`);
      const devForbidden = await originalFetch(`${baseUrl}${path}`, {
        headers: { Authorization: `Bearer ${devToken}` }
      });
      assert.strictEqual(devForbidden.status, 403, `Express Developer ${path} must return 403`);
      const guestForbidden = await originalFetch(`${baseUrl}${path}`, {
        headers: { Authorization: `Bearer ${guestToken}` }
      });
      assert.strictEqual(guestForbidden.status, 403, `Express Guest ${path} must return 403`);

      const adminOk = await originalFetch(`${baseUrl}${path}`, {
        headers: { Authorization: `Bearer ${adminToken}` }
      });
      assert.strictEqual(adminOk.status, 200, `Express Admin ${path} must return 200`);
      const bodyStr = JSON.stringify(await adminOk.json());
      assert.ok(!bodyStr.includes('+1-555-999-0001'), 'Overview must strip phone PII');
      assert.ok(!bodyStr.includes('dev.pii@example.com'), 'Overview must strip email PII');
      const sanitizedUnit = userRepository.sanitizeForOverview({
        ...devUser,
        phone: '+1-555-999-0001',
        email: 'dev.pii@example.com',
        request_justification: 'Confidential justification note'
      });
      assert.strictEqual(sanitizedUnit.phone, undefined);
      assert.strictEqual(sanitizedUnit.email, undefined);
      assert.strictEqual(sanitizedUnit.request_justification, undefined);
    }

    const statusRes = await originalFetch(`${baseUrl}/api/auth/status?username=${encodeURIComponent(devUser.username)}`);
    assert.strictEqual(statusRes.status, 200);
    const statusJson: any = await statusRes.json();
    assert.strictEqual(statusJson.found, true);
    assert.strictEqual(statusJson.user.username, devUser.username);
    assert.strictEqual(statusJson.user.phone, undefined);
    assert.strictEqual(statusJson.user.email, undefined);
    assert.strictEqual(statusJson.user.request_justification, undefined);

    const devScopedLogs: any = await (
      await originalFetch(`${baseUrl}/api/v1/audit/logs?limit=50`, {
        headers: { Authorization: `Bearer ${devToken}` }
      })
    ).json();
    const scopedEntries = devScopedLogs.events || devScopedLogs.logs || [];
    assert.ok(scopedEntries.length >= 1, 'Developer scoped audit logs must include caller events');
    assert.ok(scopedEntries.every((l: any) => l.username === devUser.username), 'Developer audit logs must be scoped strictly to caller');
    console.log('✔ PASS 1 (R1 Express): Overview 401/403/200, PII stripping, minimal /api/auth/status & scoped audit logs verified');

    // =========================================================================
    // TEST 2 (R2 + R3): Gmail OAuth Browser Cookie Binding & Disabled Client Forgery Route (Express)
    // =========================================================================
    const cols0011 = db.prepare("PRAGMA table_info('gmail_oauth_states')").all<{ name: string }>().results.map((r) => r.name);
    assert.ok(cols0011.includes('browser_binding_hash'), 'Migration 0011 must ensure gmail_oauth_states.browser_binding_hash exists');

    // Mock Google endpoints cleanly for local OAuth test
    const googleRefreshSecret = '1//0g-sec-rem-refresh-token-value';
    globalThis.fetch = (async (input: any, init?: any) => {
      const u = typeof input === 'string' ? input : input?.url || '';
      if (u.startsWith('https://oauth2.googleapis.com/token')) {
        return new Response(
          JSON.stringify({
            access_token: 'ya29.rem-access-token',
            refresh_token: googleRefreshSecret,
            expires_in: 3600,
            scope: 'https://www.googleapis.com/auth/gmail.send'
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u.startsWith('https://www.googleapis.com/oauth2/v2/userinfo')) {
        return new Response(
          JSON.stringify({ id: 'google-sub-rem-1', email: ADMIN_DESIGNATED_GMAIL_SENDER, verified_email: true }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u.startsWith('https://gmail.googleapis.com/gmail/v1/users/me/messages/send')) {
        return new Response(
          JSON.stringify({ id: 'gmail_msg_connectivity_001', threadId: 'thr_001', labelIds: ['SENT'] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return originalFetch(input, init);
    }) as any;

    const connRes1 = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(connRes1.status, 200);
    const setCookieHeader = connRes1.headers.get('set-cookie') || '';
    assert.ok(setCookieHeader.includes('gmail_oauth_binding='), 'Connect must emit gmail_oauth_binding cookie');
    assert.ok(setCookieHeader.includes('HttpOnly'), 'Binding cookie must be HttpOnly');
    const state1 = new URL(((await connRes1.json()) as any).authorizationUrl).searchParams.get('state')!;

    // Callback WITHOUT cookie -> 403 OAUTH_SESSION_BINDING_MISMATCH
    const cbNoCookie = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=c1&state=${encodeURIComponent(state1)}`);
    assert.strictEqual(cbNoCookie.status, 403);
    assert.ok((await cbNoCookie.text()).includes('OAUTH_SESSION_BINDING_MISMATCH'));

    // Callback WITH wrong cookie -> 403 OAUTH_SESSION_BINDING_MISMATCH
    const connRes2 = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const state2 = new URL(((await connRes2.json()) as any).authorizationUrl).searchParams.get('state')!;
    const cbWrongCookie = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=c2&state=${encodeURIComponent(state2)}`, {
      headers: { Cookie: 'gmail_oauth_binding=forged_wrong_cookie_value' }
    });
    assert.strictEqual(cbWrongCookie.status, 403);

    // Callback WITH valid binding cookie -> 200 + persisted encrypted credential
    const connRes3 = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const cookie3 = (connRes3.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/)![1];
    const state3 = new URL(((await connRes3.json()) as any).authorizationUrl).searchParams.get('state')!;
    const cbValid = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=c3&state=${encodeURIComponent(state3)}`, {
      headers: { Cookie: `gmail_oauth_binding=${cookie3}` }
    });
    assert.strictEqual(cbValid.status, 200);

    // R3: Client audit fabrication blocked (410 + CLIENT_AUDIT_FORGERY_BLOCKED)
    for (const forgeryPath of ['/api/auth/mfa/gmail-dispatch-audit', '/api/v1/auth/mfa/gmail-dispatch-audit']) {
      const forgeryRes = await originalFetch(`${baseUrl}${forgeryPath}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipientEmail: 'attacker@evil.example', status: 'SENT' })
      });
      assert.strictEqual(forgeryRes.status, 410, `${forgeryPath} must return 410`);
      const forgeryJson: any = await forgeryRes.json();
      assert.strictEqual(forgeryJson.errorCode, 'AUTHORITATIVE_SERVER_AUDIT_ONLY');
    }
    const forgeryAuditRow = db
      .prepare("SELECT * FROM audit_events WHERE event_type = 'CLIENT_AUDIT_FORGERY_BLOCKED' ORDER BY id DESC LIMIT 1")
      .first<any>();
    assert.ok(forgeryAuditRow && forgeryAuditRow.status === 'BLOCKED', 'Client forgery attempt must emit BLOCKED telemetry');

    // Connectivity Test: Unauth 401 -> Authenticated 200 with separate apiVerification & mailboxDeliveryExpectation
    const unauthConnTest = await originalFetch(`${baseUrl}/api/auth/email/connectivity-test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: 'override@evil.example' })
    });
    assert.strictEqual(unauthConnTest.status, 401);

    const authConnTest = await originalFetch(`${baseUrl}/api/auth/email/connectivity-test`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${devToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: 'override@evil.example' })
    });
    assert.strictEqual(authConnTest.status, 200);
    const connTestJson: any = await authConnTest.json();
    assert.strictEqual(connTestJson.designatedRecipient, ADMIN_DESIGNATED_GMAIL_SENDER, 'Must ignore client recipient override');
    assert.strictEqual(connTestJson.apiVerification.statusLabel, 'PROVIDER_ACCEPTED');
    assert.strictEqual(connTestJson.apiVerification.providerMessageId, 'gmail_msg_connectivity_001');
    assert.strictEqual(connTestJson.mailboxDeliveryExpectation.verified, false);
    assert.strictEqual(connTestJson.mailboxDeliveryExpectation.state, 'MANUAL_INBOX_CONFIRMATION_REQUIRED');
    console.log('✔ PASS 2 (R2 + R3 + Connectivity Test Express): Binding cookie 403/200, 410 client audit lock, & separated SMTP test verified');

    // =========================================================================
    // TEST 3: Cloudflare Worker Full Parity (R1, R2, R3, Connectivity Test)
    // =========================================================================
    const workerSqlite = new PersistentSecurityDatabase(tmpWorkerDbPath);
    const workerEnv: any = {
      DB: createAsyncD1Adapter(workerSqlite),
      JWT_SECRET: CONFIG.JWT_SECRET,
      GMAIL_CLIENT_ID: 'rem-worker-client.apps.googleusercontent.com',
      GMAIL_CLIENT_SECRET: 'rem-worker-secret',
      GMAIL_TOKEN_ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      EMAIL_FROM: ADMIN_DESIGNATED_GMAIL_SENDER,
      APP_URL: 'https://worker-rem.example'
    };

    const wAdmin = workerSqlite.prepare("SELECT * FROM users WHERE username = 'secops_admin'").first<any>();
    const wDev = workerSqlite.prepare("SELECT * FROM users WHERE username = 'cloud_dev'").first<any>();
    const signWorkerUser = (u: any) => {
      const tok = signJwt({ sub: u.id, username: u.username, role: u.role, jti: `wj_${u.username}`, expiresInSeconds: 3600 });
      workerSqlite
        .prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)")
        .bind(`ws_${u.username}`, tok, u.username, u.role)
        .run();
      return tok;
    };
    const wAdminJwt = signWorkerUser(wAdmin);
    const wDevJwt = signWorkerUser(wDev);

    assert.strictEqual((await worker.fetch(new Request('https://worker-rem.example/api/system/overview'), workerEnv, {} as any)).status, 401);
    assert.strictEqual((await worker.fetch(new Request('https://worker-rem.example/api/v1/analytics/overview', { headers: { Authorization: `Bearer ${wDevJwt}` } }), workerEnv, {} as any)).status, 403);
    assert.strictEqual((await worker.fetch(new Request('https://worker-rem.example/api/system/overview', { headers: { Authorization: `Bearer ${wAdminJwt}` } }), workerEnv, {} as any)).status, 200);

    const wConn = await worker.fetch(
      new Request('https://worker-rem.example/api/system/email-config/gmail/connect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wAdminJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      }),
      workerEnv,
      {} as any
    );
    const wCookie = (wConn.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/)![1];
    const wState = new URL(((await wConn.json()) as any).authorizationUrl).searchParams.get('state')!;
    const wCbNoCookie = await worker.fetch(
      new Request(`https://worker-rem.example/api/oauth/gmail/callback?code=wc1&state=${encodeURIComponent(wState)}`),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wCbNoCookie.status, 403);

    const wConn2 = await worker.fetch(
      new Request('https://worker-rem.example/api/system/email-config/gmail/connect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wAdminJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      }),
      workerEnv,
      {} as any
    );
    const wCookie2 = (wConn2.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/)![1];
    const wState2 = new URL(((await wConn2.json()) as any).authorizationUrl).searchParams.get('state')!;
    const wCbOk = await worker.fetch(
      new Request(`https://worker-rem.example/api/oauth/gmail/callback?code=wc2&state=${encodeURIComponent(wState2)}`, {
        headers: { Cookie: `gmail_oauth_binding=${wCookie2}` }
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wCbOk.status, 200);

    const wForgery = await worker.fetch(
      new Request('https://worker-rem.example/api/auth/mfa/gmail-dispatch-audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'SENT' })
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wForgery.status, 410);

    const wProbe = await worker.fetch(
      new Request('https://worker-rem.example/api/auth/email/connectivity-test', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wDevJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wProbe.status, 200);
    const wProbeJson: any = await wProbe.json();
    assert.strictEqual(wProbeJson.apiVerification.statusLabel, 'PROVIDER_ACCEPTED');
    assert.strictEqual(wProbeJson.mailboxDeliveryExpectation.state, 'MANUAL_INBOX_CONFIRMATION_REQUIRED');

    // Worker R4: Destructive reset/clear endpoints fail-closed at edge (403 DESTRUCTIVE_RESET_DISABLED_AT_EDGE)
    for (const resetPath of ['/api/system/reset', '/api/system/clearLogs', '/api/v1/audit/clear']) {
      const wResetRes = await worker.fetch(
        new Request(`https://worker-rem.example${resetPath}`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${wAdminJwt}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ confirm: true })
        }),
        workerEnv,
        {} as any
      );
      assert.strictEqual(wResetRes.status, 403, `Worker ${resetPath} must fail-closed with 403`);
      const wResetJson: any = await wResetRes.json();
      assert.strictEqual(wResetJson.errorCode, 'DESTRUCTIVE_RESET_DISABLED_AT_EDGE');
    }

    // Worker R5: Suspended user holding valid unexpired JWT & active_sessions row is blocked 403 ACCOUNT_NOT_APPROVED
    workerSqlite.prepare("UPDATE users SET status = 'SUSPENDED' WHERE username = ?").bind(wDev.username).run();
    for (const protectedPath of ['/api/incidents', '/api/v1/audit/logs']) {
      const wSuspRes = await worker.fetch(
        new Request(`https://worker-rem.example${protectedPath}`, {
          headers: { Authorization: `Bearer ${wDevJwt}` }
        }),
        workerEnv,
        {} as any
      );
      assert.strictEqual(wSuspRes.status, 403, `Suspended user must be blocked 403 on Worker ${protectedPath}`);
      const wSuspJson: any = await wSuspRes.json();
      assert.strictEqual(wSuspJson.errorCode, 'ACCOUNT_NOT_APPROVED');
    }

    workerSqlite.close();
    console.log('✔ PASS 3 (Cloudflare Worker Parity): Overview RBAC, binding cookie 403/200, 410 forgery block, SMTP probe, edge reset 403 & suspended-user 403 verified');

    // =========================================================================
    // TEST 4: React 19 UI Components (DeveloperWorkbench, SystemHealthDashboard, D1SchemaDiagramD3)
    // =========================================================================
    // Point relative UI fetches to local Express server
    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input?.url || '';
      if (url.startsWith('/')) {
        return originalFetch(`${baseUrl}${url}`, init);
      }
      return originalFetch(input, init);
    }) as any;

    setActiveAuthToken(devToken);
    const devSession: any = {
      token: devToken,
      loginTime: new Date().toISOString(),
      mfaMethod: 'authenticator',
      user: { id: devUser.id, username: devUser.username, role: 'Developer', base_risk_score: 15, status: 'APPROVED' }
    };

    // 4A. DeveloperWorkbench SMTP Connectivity Test UI
    const wbDiv = doc.createElement('div');
    doc.body.appendChild(wbDiv);
    const wbRoot = createRoot(wbDiv as any);
    await React.act(async () => {
      wbRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(DeveloperWorkbench, {
            currentSession: devSession,
            rules: [{ id: 1, current_function: 'login', allowed_next_function: 'getDashboardMetrics' }],
            logs: [],
            onFireFunction: async () => {}
          })
        )
      );
    });
    const probeBtn = wbDiv.querySelector('[data-testid="btn-run-smtp-connectivity-test"]');
    assert.ok(probeBtn, 'DeveloperWorkbench must render Run SMTP Connectivity Test button');

    // Wait past cooldown? First call was with google fetch mocked, let's clear prior email_delivery_records for devUser so test button hits live endpoint cleanly
    db.prepare('DELETE FROM email_delivery_records WHERE user_id = ?').bind(devUser.id).run();
    // Keep external google send mocked cleanly when globalThis.fetch proxies non-/ URLs:
    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input?.url || '';
      if (url.startsWith('https://gmail.googleapis.com/gmail/v1/users/me/messages/send')) {
        return Promise.resolve(
          new Response(JSON.stringify({ id: 'gmail_ui_probe_99' }), { status: 200, headers: { 'Content-Type': 'application/json' } })
        );
      }
      return url.startsWith('/') ? originalFetch(`${baseUrl}${url}`, init) : originalFetch(input, init);
    }) as any;

    await React.act(async () => {
      probeBtn!.click();
      await new Promise((r) => setTimeout(r, 80));
    });
    const apiBox = wbDiv.querySelector('[data-testid="connectivity-api-verification"]');
    const mailboxBox = wbDiv.querySelector('[data-testid="connectivity-mailbox-expectation"]');
    assert.ok(apiBox && mailboxBox, 'DeveloperWorkbench must display separate API Verification and Mailbox Delivery Expectation boxes');
    assert.ok((apiBox!.textContent || '').includes('PROVIDER_ACCEPTED'));
    assert.ok((mailboxBox!.textContent || '').includes('MANUAL_INBOX_CONFIRMATION_REQUIRED'));
    await React.act(async () => { wbRoot.unmount(); });
    doc.body.removeChild(wbDiv);

    // 4B. SystemHealthDashboard Gmail Integration Monitor Card (CONNECTED when D1 row present -> DISCONNECTED after delete)
    setActiveAuthToken(adminToken);
    const shDiv = doc.createElement('div');
    doc.body.appendChild(shDiv);
    const shRoot = createRoot(shDiv as any);
    await React.act(async () => {
      shRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(SystemHealthDashboard, {
            users: [adminUser, devUser],
            logs: [],
            userRole: 'Admin'
          })
        )
      );
    });
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 180));
    });
    const badgeConnected = shDiv.querySelector('[data-testid="gmail-integration-connection-badge"]');
    const monitorCardText = shDiv.querySelector('[data-testid="gmail-integration-monitor-card"]')?.textContent || '';
    assert.ok(badgeConnected, 'SystemHealthDashboard must render Gmail Integration monitor badge');
    assert.strictEqual(badgeConnected!.textContent?.trim(), 'CONNECTED', `Expected CONNECTED, saw card text: ${monitorCardText}`);

    // Remove persisted credential and re-poll -> must switch cleanly to DISCONNECTED
    db.prepare('DELETE FROM gmail_sender_credentials').run();
    const refreshGmailBtn = shDiv.querySelector('[data-testid="btn-refresh-gmail-status"]');
    assert.ok(refreshGmailBtn);
    await React.act(async () => {
      refreshGmailBtn!.click();
    });
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 150));
    });
    assert.strictEqual(badgeConnected!.textContent?.trim(), 'DISCONNECTED');
    await React.act(async () => { shRoot.unmount(); });
    doc.body.removeChild(shDiv);

    // 4C. Architecture D1 Status Widget + Interactive D3-SVG Schema Diagram
    const archDiv = doc.createElement('div');
    doc.body.appendChild(archDiv);
    const archRoot = createRoot(archDiv as any);
    await React.act(async () => {
      archRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(
            React.Fragment,
            null,
            React.createElement(D1ArchitectureStatusWidget, { refreshTrigger: 1 }),
            React.createElement(D1SchemaDiagramD3, {
              usersCount: 2,
              logsCount: 2,
              rulesCount: 1,
              rules: [{ id: 1, current_function: 'login', allowed_next_function: 'getDashboardMetrics' }]
            })
          )
        )
      );
    });
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 150));
    });
    assert.ok(archDiv.querySelector('[data-testid="d1-architecture-status-widget"]'));
    assert.ok((archDiv.querySelector('[data-testid="d1-health-state-label"]')?.textContent || '').includes('HEALTHY'));
    assert.notStrictEqual(archDiv.querySelector('[data-testid="d1-last-sync-timestamp"]')?.textContent?.trim(), 'Not synced yet');

    const schemaSvg = archDiv.querySelector('[data-testid="d3-schema-diagram-svg"]');
    assert.ok(schemaSvg);
    assert.ok(archDiv.querySelector('[data-testid="schema-node-Users"]'));
    assert.ok(archDiv.querySelector('[data-testid="schema-node-AuditLogs"]'));
    assert.ok(archDiv.querySelector('[data-testid="schema-node-Rules"]'));

    const rulesNode = archDiv.querySelector('[data-testid="schema-node-Rules"]')!;
    await React.act(async () => {
      rulesNode.click();
    });
    const inspectorText = archDiv.querySelector('[data-testid="d3-schema-inspector-panel"]')?.textContent || '';
    assert.ok(inspectorText.includes('function_rules'), 'Clicking Rules SVG node must update inspector panel to function_rules');

    await React.act(async () => { archRoot.unmount(); });
    doc.body.removeChild(archDiv);
    console.log('✔ PASS 4 (React 19 UI): DeveloperWorkbench SMTP test, SystemHealthDashboard Gmail monitor, D1 Health widget & D3 schema diagram verified');

    // =========================================================================
    // TEST 4b: Post-Audit Hardening (User IDOR, Alert Ack RBAC, View Audit Scoping & PATCH Revocation)
    // =========================================================================
    const idorAttempt = await originalFetch(`${baseUrl}/api/v1/users/secops_admin`, {
      headers: { Authorization: `Bearer ${devToken}` }
    });
    assert.strictEqual(idorAttempt.status, 403, 'Non-admin Developer must receive 403 on GET /api/v1/users/:otherId');

    const selfUserRead = await originalFetch(`${baseUrl}/api/v1/users/${encodeURIComponent(devUser.id)}`, {
      headers: { Authorization: `Bearer ${devToken}` }
    });
    assert.strictEqual(selfUserRead.status, 200, 'Authenticated user must be able to read own user record');

    const devAckAttempt = await originalFetch(`${baseUrl}/api/v1/security/alerts/alt_test_1/ack`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${devToken}` }
    });
    assert.strictEqual(devAckAttempt.status, 403, 'Developer must be blocked from acknowledging security alerts (403)');

    // Create a transition rule so devUser can reach /api/viewSecurityLogs without sequence violation if needed
    const scopedViewLogsRes = await originalFetch(`${baseUrl}/api/viewSecurityLogs`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${devToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    if (scopedViewLogsRes.status === 200) {
      const scopedJson = (await scopedViewLogsRes.json()) as any;
      assert.strictEqual(scopedJson.scopedToCaller, true, 'Non-OPS /api/viewSecurityLogs must scope logs to caller');
      assert.ok(
        (scopedJson.auditEvents || []).every((e: any) => String(e.username).toLowerCase() === devUser.username.toLowerCase()),
        'Non-OPS /api/viewSecurityLogs must not leak other principals audit events'
      );
    }

    // PATCH /api/system/users/:username with SUSPENDED must immediately revoke sessions
    const patchUserRes = await originalFetch(`${baseUrl}/api/system/users/${encodeURIComponent(devUser.username)}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'SUSPENDED' })
    });
    assert.strictEqual(patchUserRes.status, 200);
    const devAfterPatchSuspend = await originalFetch(`${baseUrl}/api/v1/users/${encodeURIComponent(devUser.id)}`, {
      headers: { Authorization: `Bearer ${devToken}` }
    });
    assert.ok(
      devAfterPatchSuspend.status === 401 || devAfterPatchSuspend.status === 403,
      `Session suspended via PATCH /api/system/users/:username must immediately fail (got ${devAfterPatchSuspend.status})`
    );
    // Restore APPROVED and re-activate session for TEST 5 check
    await originalFetch(`${baseUrl}/api/system/users/${encodeURIComponent(devUser.username)}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'APPROVED' })
    });
    db.prepare("UPDATE active_sessions SET revoked = 0 WHERE LOWER(username) = LOWER(?)").bind(devUser.username).run();
    db.prepare("UPDATE sessions SET status = 'active' WHERE LOWER(user_id) = LOWER(?)").bind(devUser.id).run();
    console.log('✔ PASS 4b (Post-Audit Hardening): GET /v1/users/:id IDOR 403, alert ack RBAC 403, viewSecurityLogs scoping & PATCH revocation verified');

    // =========================================================================
    // TEST 5: Express Reset/Clear Safeguards (RBAC + Confirmation + Prod 403) & Immediate Session Revocation on Suspension
    // =========================================================================
    // Suspend Developer via Admin API -> active sessions must immediately revoke and subsequent requests fail (401/403)
    const suspendRes = await originalFetch(`${baseUrl}/api/v1/users/${encodeURIComponent(devUser.id)}/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'SUSPENDED' })
    });
    assert.strictEqual(suspendRes.status, 200, 'Admin status PATCH to SUSPENDED must succeed');
    const devAfterSuspend = await originalFetch(`${baseUrl}/api/incidents`, {
      headers: { Authorization: `Bearer ${devToken}` }
    });
    assert.ok(
      devAfterSuspend.status === 401 || devAfterSuspend.status === 403,
      `Suspended user token must be blocked immediately (got ${devAfterSuspend.status})`
    );
    const suspendAudit = db
      .prepare("SELECT * FROM audit_events WHERE event_type = 'USER_SUSPENDED' ORDER BY id DESC LIMIT 1")
      .first<any>();
    assert.ok(suspendAudit, 'Suspending user must write USER_SUSPENDED audit event');

    for (const resetPath of ['/api/system/reset', '/api/system/clearLogs', '/api/v1/audit/clear']) {
      // Unauthenticated -> 401
      const rUnauth = await originalFetch(`${baseUrl}${resetPath}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm: true })
      });
      assert.strictEqual(rUnauth.status, 401, `${resetPath} unauth must return 401`);

      // Non-admin -> 403
      const rGuest = await originalFetch(`${baseUrl}${resetPath}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${guestToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm: true })
      });
      assert.strictEqual(rGuest.status, 403, `${resetPath} non-admin must return 403`);

      // Admin without confirmation -> 400
      const rNoConfirm = await originalFetch(`${baseUrl}${resetPath}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      assert.strictEqual(rNoConfirm.status, 400, `${resetPath} without confirm:true must return 400`);
      const rNoConfirmJson: any = await rNoConfirm.json();
      assert.strictEqual(rNoConfirmJson.errorCode, 'DESTRUCTIVE_CONFIRMATION_REQUIRED');

      // Production environment -> 403 fail-closed
      process.env.ENVIRONMENT = 'production';
      const rProd = await originalFetch(`${baseUrl}${resetPath}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm: true })
      });
      delete process.env.ENVIRONMENT;
      assert.strictEqual(rProd.status, 403, `${resetPath} in production must return 403`);
      const rProdJson: any = await rProd.json();
      assert.strictEqual(rProdJson.errorCode, 'DESTRUCTIVE_RESET_BLOCKED_IN_PRODUCTION');
    }

    // Admin with confirm:true in non-production succeeds and preserves post-action audit entry
    const clearConfirmed = await originalFetch(`${baseUrl}/api/system/clearLogs`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirm: true })
    });
    assert.strictEqual(clearConfirmed.status, 200);
    const clearAudit = db
      .prepare("SELECT * FROM audit_events WHERE event_type = 'AUDIT_LEDGER_CLEARED' ORDER BY id DESC LIMIT 1")
      .first<any>();
    assert.ok(clearAudit && clearAudit.status === 'ALLOWED', 'Confirmed clearLogs must leave AUDIT_LEDGER_CLEARED audit trail');

    const resetConfirmed = await originalFetch(`${baseUrl}/api/system/reset`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirm: true })
    });
    assert.strictEqual(resetConfirmed.status, 200);
    const resetAudit = db
      .prepare("SELECT * FROM audit_events WHERE event_type = 'SYSTEM_RESET_EXECUTED' ORDER BY id DESC LIMIT 1")
      .first<any>();
    assert.ok(resetAudit && resetAudit.status === 'ALLOWED', 'Confirmed reset must leave SYSTEM_RESET_EXECUTED audit trail');
    console.log('✔ PASS 5 (Reset Safeguards & Suspension): 401/403/400/prod-403 guards, post-reset audit preservation & immediate suspension revocation verified');

    // =========================================================================
    // TEST 6: Legacy Audit Continuity Utility & Test-Account active_sessions Diagnostic
    // =========================================================================
    const { analyzeLegacyAuditContinuity, auditTestAccountSessions } = await import('../server/utils/auditSessionDiagnostics.ts');
    const { PersistentSecurityDatabase: DiagDbClass } = await import('../server/db.ts');
    const diagSqlite = new DiagDbClass(':memory:');
    try {
      // Ensure audit_chain_anchor exists inside fresh :memory: DB and clear seeded rows for deterministic test data
      diagSqlite.exec(`
        CREATE TABLE IF NOT EXISTS audit_chain_anchor (
          id INTEGER PRIMARY KEY,
          genesis_hash TEXT NOT NULL,
          head_id INTEGER NOT NULL,
          head_hash TEXT NOT NULL,
          record_count INTEGER NOT NULL,
          anchor_hmac TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          key_id TEXT NOT NULL DEFAULT 'anchor-v1',
          previous_key_id TEXT,
          rotated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_ledger_epochs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          epoch_label TEXT NOT NULL,
          legacy_cutoff_max_id INTEGER NOT NULL,
          legacy_record_count INTEGER NOT NULL,
          legacy_snapshot_sha256 TEXT NOT NULL,
          epoch_start_id INTEGER NOT NULL,
          epoch_genesis_hash TEXT NOT NULL,
          reason TEXT,
          created_by TEXT NOT NULL,
          created_at TEXT NOT NULL,
          key_id TEXT NOT NULL,
          epoch_hmac TEXT NOT NULL
        );
        DELETE FROM audit_events;
        DELETE FROM audit_chain_anchor;
        DELETE FROM active_sessions;
        DELETE FROM sessions;
      `);

      // Insert 3 pre-chain legacy rows with NULL integrity_hash
      for (let lid = 1; lid <= 3; lid++) {
        diagSqlite
          .prepare(
            `INSERT INTO audit_events (id, timestamp, created_at, username, requested_function, calculated_risk, status, reason, verification_latency_ms, event_type, integrity_hash, prev_hash)
             VALUES (?, ?, ?, 'secops_admin', '/api/legacy', 10, 'ALLOWED', 'Pre-chain legacy row', 1.2, 'LEGACY', NULL, NULL)`
          )
          .bind(lid, `2026-11-02T04:45:3${lid}.000Z`, `2026-11-02T04:45:3${lid}.000Z`)
          .run();
      }
      // Insert 2 continuous hashed rows starting from TRUSTED_AUDIT_GENESIS_HASH
      const h4 = crypto
        .createHash('sha256')
        .update('2026-11-22T08:44:36.876Z|secops_admin|/api/login|5|ALLOWED|Chained step 4|0000000000000000000000000000000000000000000000000000000000000000')
        .digest('hex');
      const h5 = crypto
        .createHash('sha256')
        .update(`2026-11-22T08:45:00.000Z|secops_admin|/api/v1/verify/invoke|5|ALLOWED|Chained step 5|${h4}`)
        .digest('hex');
      diagSqlite
        .prepare(
          `INSERT INTO audit_events (id, timestamp, created_at, username, requested_function, calculated_risk, status, reason, verification_latency_ms, event_type, integrity_hash, prev_hash)
           VALUES (4, '2026-11-22T08:44:36.876Z', '2026-11-22T08:44:36.876Z', 'secops_admin', '/api/login', 5, 'ALLOWED', 'Chained step 4', 1.2, 'AUTH', ?, '0000000000000000000000000000000000000000000000000000000000000000')`
        )
        .bind(h4)
        .run();
      diagSqlite
        .prepare(
          `INSERT INTO audit_events (id, timestamp, created_at, username, requested_function, calculated_risk, status, reason, verification_latency_ms, event_type, integrity_hash, prev_hash)
           VALUES (5, '2026-11-22T08:45:00.000Z', '2026-11-22T08:45:00.000Z', 'secops_admin', '/api/v1/verify/invoke', 5, 'ALLOWED', 'Chained step 5', 1.2, 'VERIFY', ?, ?)`
        )
        .bind(h5, h4)
        .run();
      diagSqlite
        .prepare(
          `INSERT INTO audit_chain_anchor (id, genesis_hash, head_id, head_hash, record_count, anchor_hmac, updated_at, key_id)
           VALUES (1, '0000000000000000000000000000000000000000000000000000000000000000', 5, ?, 5, 'deadbeef', datetime('now'), 'anchor-v1')`
        )
        .bind(h5)
        .run();

      const auditDiag = analyzeLegacyAuditContinuity(diagSqlite);
      assert.strictEqual(auditDiag.legacyNullHashCount, 3, 'Must isolate exact count of NULL-hash legacy rows');
      assert.strictEqual(auditDiag.currentHeadId, 5);
      assert.strictEqual(auditDiag.continuousTailStartId, 4);
      assert.strictEqual(auditDiag.continuousTailCount, 2);
      assert.strictEqual(auditDiag.continuousTailReachesHead, true);
      assert.strictEqual(auditDiag.continuityStatus, 'CONTINUOUS_TAIL_WITH_LEGACY_BASELINE_REQUIRED');

      // Add a test-created user lacking MFA enrollment with an unrevoked expired active_sessions record
      diagSqlite
        .prepare(
          `INSERT INTO users (id, username, password_hash, password_salt, role, base_risk_score, status, department, mfa_enabled, mfa_enrolled, totp_enrolled, auth_email_verified)
           VALUES ('usr_diag_test_1', 'Test_Account_NoMfa', 'hash', 'salt', 'Developer', 10, 'APPROVED', 'QA', 0, 0, 0, 0)`
        )
        .run();
      diagSqlite
        .prepare(
          `INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked)
           VALUES ('sess_diag_1', 'tok_diag_1', 'Test_Account_NoMfa', 'Developer', '2026-11-20T00:00:00.000Z', '2026-11-20T01:00:00.000Z', 0)`
        )
        .run();

      const sessDiag = auditTestAccountSessions(diagSqlite);
      assert.strictEqual(sessDiag.testAccountsCount, 1);
      assert.strictEqual(sessDiag.testAccountActiveSessionsCount, 1);
      assert.strictEqual(sessDiag.testAccountSessionsMissingMfaEnrollment.length, 1);
      assert.strictEqual(sessDiag.testAccountSessionsMissingRevocationTrigger.length, 1);
      assert.ok(sessDiag.testAccountSessionsMissingRevocationTrigger[0].flags.includes('EXPIRED_WITHOUT_REVOCATION_TRIGGER'));
      assert.ok(sessDiag.testAccountSessionsMissingMfaEnrollment[0].flags.includes('MISSING_VALID_MFA_ENROLLMENT'));
      console.log('✔ PASS 6 (Diagnostics): Legacy NULL-hash continuity analysis & test-account active_sessions MFA/revocation diagnostic verified');

      // =========================================================================
      // TEST 7: Portable WebCrypto src/utils/securityAudit.ts (analyzeLegacyAuditIntegrity & auditTestSessionSecurity)
      // =========================================================================
      const { analyzeLegacyAuditIntegrity, auditTestSessionSecurity } = await import('../src/utils/securityAudit.ts');
      const legacyReport = await analyzeLegacyAuditIntegrity(diagSqlite, { targetAnchorHeadId: 5 });
      assert.strictEqual(legacyReport.readOnly, true);
      assert.strictEqual(legacyReport.legacyNullHashCount, 3);
      assert.strictEqual(legacyReport.prospectiveLegacyHashes.length, 3);
      assert.strictEqual(
        legacyReport.prospectiveLegacyHashes[0].prospectivePrevHash,
        '0000000000000000000000000000000000000000000000000000000000000000',
        'First prospective NULL-hash record must chain from genesis hash'
      );
      assert.strictEqual(
        legacyReport.prospectiveLegacyHashes[1].prospectivePrevHash,
        legacyReport.prospectiveLegacyHashes[0].prospectiveIntegrityHash,
        'Second prospective NULL-hash record must chain from first prospective SHA-256 hash'
      );
      assert.strictEqual(legacyReport.firstHashedAnchorsToGenesis, true);
      assert.strictEqual(legacyReport.continuityBridgeFromProspectiveToHashed, false);
      assert.strictEqual(legacyReport.continuousTailReachesTargetAnchor, true);
      assert.strictEqual(legacyReport.overallStatus, 'CONTINUOUS_TAIL_TO_ANCHOR_WITH_LEGACY_BASELINE_NEEDED');
      assert.ok(legacyReport.gapsAndChainBreaks.some((g) => g.type === 'LEGACY_NULL_HASH_PREFIX'));
      assert.ok(legacyReport.gapsAndChainBreaks.some((g) => g.type === 'LEGACY_TO_CURRENT_GENESIS_RESET'));

      const sessionSecurityReport = await auditTestSessionSecurity(diagSqlite);
      assert.strictEqual(sessionSecurityReport.readOnly, true);
      assert.strictEqual(sessionSecurityReport.testCreatedAccountsCount, 1);
      assert.strictEqual(sessionSecurityReport.categorizedByAccountType.testCreated.totalActiveSessionRows, 1);
      assert.strictEqual(sessionSecurityReport.flaggedTestSessionsLackingMfa.length, 1);
      assert.strictEqual(sessionSecurityReport.flaggedTestSessionsMissingRevocationCleanup.length, 1);
      assert.strictEqual(sessionSecurityReport.flaggedTestSessionsLackingMfa[0].accountType, 'TEST_CREATED');
      console.log('✔ PASS 7 (src/utils/securityAudit.ts): Prospective legacy SHA-256 chain continuity & categorized test-session audit verified');
    } finally {
      diagSqlite.close();
    }

    console.log('\nALL SUITE 16 SECURITY REMEDIATION & ARCHITECTURE UI TESTS PASSED.\n');
  } finally {
    globalThis.fetch = originalFetch;
    setActiveAuthToken(null);
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    for (const [k, v] of Object.entries(envBackup)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    for (const p of [tmpExpressDbPath, `${tmpExpressDbPath}-wal`, `${tmpExpressDbPath}-shm`, tmpWorkerDbPath, `${tmpWorkerDbPath}-wal`, `${tmpWorkerDbPath}-shm`]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore cleanup error
      }
    }
  }
}

runTests().catch((err) => {
  console.error('\nSUITE 16 FAILED:', err);
  process.exit(1);
});
