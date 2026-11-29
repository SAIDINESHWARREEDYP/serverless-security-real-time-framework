import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpExpressDbPath = `/tmp/test_email_mfa_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_email_mfa_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
process.env.SECURITY_DB_PATH = tmpExpressDbPath;

function installMinimalDomShim() {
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
    get lastChild() {
      return this.childNodes[this.childNodes.length - 1] || null;
    }
    get nextSibling() {
      if (!this.parentNode) return null;
      const idx = this.parentNode.childNodes.indexOf(this);
      return idx >= 0 && idx + 1 < this.parentNode.childNodes.length ? this.parentNode.childNodes[idx + 1] : null;
    }
    get previousSibling() {
      if (!this.parentNode) return null;
      const idx = this.parentNode.childNodes.indexOf(this);
      return idx > 0 ? this.parentNode.childNodes[idx - 1] : null;
    }
    appendChild(child: MiniNode) {
      return this.insertBefore(child, null);
    }
    insertBefore(child: MiniNode, ref: MiniNode | null) {
      if (child.nodeType === 11) {
        for (const fc of [...child.childNodes]) this.insertBefore(fc, ref);
        return child;
      }
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      if (!ref) this.childNodes.push(child);
      else {
        const idx = this.childNodes.indexOf(ref);
        if (idx === -1) this.childNodes.push(child);
        else this.childNodes.splice(idx, 0, child);
      }
      return child;
    }
    removeChild(child: MiniNode) {
      const idx = this.childNodes.indexOf(child);
      if (idx !== -1) {
        this.childNodes.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }
    replaceChild(newChild: MiniNode, oldChild: MiniNode) {
      this.insertBefore(newChild, oldChild);
      this.removeChild(oldChild);
      return oldChild;
    }
    contains(other: MiniNode | null): boolean {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    addEventListener(type: string, fn: Function) {
      if (!fn) return;
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(fn);
    }
    removeEventListener(type: string, fn: Function) {
      this.listeners.get(type)?.delete(fn);
    }
    dispatchEvent(evt: any) {
      evt.target = evt.target || this;
      let cur: MiniNode | null = this;
      while (cur) {
        evt.currentTarget = cur;
        const set = cur.listeners.get(evt.type);
        if (set) for (const fn of [...set]) fn.call(cur, evt);
        const propHandler = (cur as any)[`on${evt.type}`];
        if (typeof propHandler === 'function') propHandler.call(cur, evt);
        if (!evt.bubbles) break;
        cur = cur.parentNode;
      }
      return !evt.defaultPrevented;
    }
    get nodeValue(): string | null {
      return this.nodeType === 3 || this.nodeType === 8 ? this._text : null;
    }
    set nodeValue(v: any) {
      if (this.nodeType === 3 || this.nodeType === 8) {
        this._text = v === null || v === undefined ? '' : String(v);
      }
    }
    get textContent(): string {
      if (this.nodeType === 3 || this.nodeType === 8) return this._text;
      return this.childNodes.map((c) => c.textContent).join('');
    }
    set textContent(v: string) {
      if (this.nodeType === 3 || this.nodeType === 8) {
        this._text = String(v ?? '');
        return;
      }
      this.childNodes.forEach((c) => { c.parentNode = null; });
      this.childNodes = [];
      if (v !== '' && v !== null && v !== undefined) {
        const tn = new MiniNode(3, '#text', this.ownerDocument);
        tn._text = String(v);
        tn.parentNode = this;
        this.childNodes.push(tn);
      }
    }
  }

  class MiniElement extends MiniNode {
    tagName: string;
    attributes = new Map<string, string>();
    style: Record<string, any> = new Proxy(
      { setProperty: () => {}, removeProperty: () => {} },
      {
        get(target, prop) {
          return prop in target ? (target as any)[prop] : '';
        },
        set(target, prop, val) {
          (target as any)[prop] = val;
          return true;
        }
      }
    );
    disabled = false;
    value = '';
    type = '';
    oninput: any = null;
    onchange: any = null;
    onsubmit: any = null;
    onclick: any = null;
    classList = { add: () => {}, remove: () => {}, contains: () => false };
    constructor(tagName: string, ownerDocument: any) {
      super(1, tagName.toUpperCase(), ownerDocument);
      this.tagName = tagName.toUpperCase();
    }
    get className() {
      return this.attributes.get('class') || '';
    }
    set className(val: string) {
      this.attributes.set('class', String(val || ''));
    }
    set innerHTML(val: string) {
      if (!val) {
        this.childNodes.forEach((c) => { c.parentNode = null; });
        this.childNodes = [];
      }
    }
    get innerHTML() {
      return '';
    }
    setAttribute(k: string, v: string) {
      this.attributes.set(k, String(v));
      if (k === 'disabled') this.disabled = String(v) !== 'false';
      if (k === 'value') this.value = String(v);
    }
    getAttribute(k: string) {
      return this.attributes.get(k) ?? null;
    }
    removeAttribute(k: string) {
      this.attributes.delete(k);
      if (k === 'disabled') this.disabled = false;
    }
    hasAttribute(k: string) {
      return this.attributes.has(k);
    }
    click() {
      if (this.disabled) return;
      this.dispatchEvent(new MiniEvent('click', { bubbles: true, cancelable: true }));
    }
    focus() {
      if (this.ownerDocument) this.ownerDocument.activeElement = this;
    }
    blur() {
      if (this.ownerDocument && this.ownerDocument.activeElement === this) {
        this.ownerDocument.activeElement = this.ownerDocument.body;
      }
    }
    querySelectorAll(sel: string): MiniElement[] {
      const out: MiniElement[] = [];
      const walk = (n: MiniNode) => {
        for (const c of n.childNodes) {
          if (c instanceof MiniElement) {
            if (sel === '[role="dialog"]' && c.getAttribute('role') === 'dialog') out.push(c);
            else if (sel === 'button' && c.tagName === 'BUTTON') out.push(c);
            else if (sel === 'img' && c.tagName === 'IMG') out.push(c);
            walk(c);
          }
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel: string) {
      return this.querySelectorAll(sel)[0] || null;
    }
  }

  class MiniIFrameElement extends MiniElement {}
  class MiniSVGElement extends MiniElement {}

  class MiniDocument extends MiniNode {
    documentElement: MiniElement;
    head: MiniElement;
    body: MiniElement;
    activeElement: any = null;
    defaultView: any = globalThis;
    location = { href: 'http://127.0.0.1:3000/' };
    oninput: any = null;
    onchange: any = null;
    onsubmit: any = null;
    onclick: any = null;

    constructor() {
      super(9, '#document', null);
      this.ownerDocument = this;
      this.documentElement = new MiniElement('html', this);
      this.head = new MiniElement('head', this);
      this.body = new MiniElement('body', this);
      this.documentElement.appendChild(this.head);
      this.documentElement.appendChild(this.body);
      this.activeElement = this.body;
    }
    createElement(tag: string) {
      return new MiniElement(tag, this);
    }
    createElementNS(_ns: string, tag: string) {
      return new MiniElement(tag, this);
    }
    createTextNode(t: string) {
      const n = new MiniNode(3, '#text', this);
      n._text = String(t);
      return n;
    }
    createComment(t: string) {
      const n = new MiniNode(8, '#comment', this);
      n._text = String(t);
      return n;
    }
    createDocumentFragment() {
      return new MiniNode(11, '#document-fragment', this);
    }
    querySelectorAll(sel: string) {
      return this.body.querySelectorAll(sel);
    }
    querySelector(sel: string) {
      return this.body.querySelector(sel);
    }
  }

  const doc = new MiniDocument();
  const ls = {
    _m: new Map<string, string>(),
    getItem(k: string) { return this._m.get(k) ?? null; },
    setItem(k: string, v: string) { this._m.set(k, String(v)); },
    removeItem(k: string) { this._m.delete(k); },
    clear() { this._m.clear(); }
  };
  const ss = {
    _m: new Map<string, string>(),
    getItem(k: string) { return this._m.get(k) ?? null; },
    setItem(k: string, v: string) { this._m.set(k, String(v)); },
    removeItem(k: string) { this._m.delete(k); },
    clear() { this._m.clear(); }
  };

  (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
  (globalThis as any).window = globalThis;
  (globalThis as any).document = doc;
  (globalThis as any).Document = MiniDocument;
  (globalThis as any).Node = MiniNode;
  (globalThis as any).Element = MiniElement;
  (globalThis as any).HTMLElement = MiniElement;
  (globalThis as any).HTMLInputElement = MiniElement;
  (globalThis as any).HTMLButtonElement = MiniElement;
  (globalThis as any).HTMLFormElement = MiniElement;
  (globalThis as any).HTMLIFrameElement = MiniIFrameElement;
  (globalThis as any).SVGElement = MiniSVGElement;
  (globalThis as any).Event = MiniEvent;
  (globalThis as any).location = { protocol: 'http:', host: '127.0.0.1:3000', origin: 'http://127.0.0.1:3000', href: 'http://127.0.0.1:3000/' };
  (globalThis as any).matchMedia = () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} });
  Object.defineProperty(globalThis, 'localStorage', { value: ls, configurable: true });
  Object.defineProperty(globalThis, 'sessionStorage', { value: ss, configurable: true });
  return doc;
}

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

async function runTests() {
  console.log('\n=== RUNNING INDIVIDUAL EMAIL OTP & DELIVERY SECURITY TEST SUITE ===\n');

  const expressMod = await import('express');
  const express = expressMod.default;
  const { db, PersistentSecurityDatabase } = await import('../server/db.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { hashPassword } = await import('../server/utils/crypto.ts');
  const worker = (await import('../src/worker.ts')).default;

  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;

  try {
    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);
    app.use('/api', rootRouter);
    app.use(errorHandlerMiddleware);
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    // =========================================================================
    // TEST 1: Deprecated /api/auth/mfa/dispatch-payload returns 410 Gone, and /api/auth/mfa/email/send works cleanly
    // =========================================================================
    const legacyRes = await originalFetch(`${baseUrl}/api/auth/mfa/dispatch-payload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: 'any' })
    });
    assert.strictEqual(legacyRes.status, 410, 'Legacy dispatch-payload must return HTTP 410 Gone');

    const testUser = `EmailOtpUser_${Date.now()}`;
    const testPwd = `StrongEmail_${Date.now()}!`;
    const userEmail = `ind_user_${Date.now()}@example.com`;
    userRepository.create({
      username: testUser,
      password: testPwd,
      role: 'Developer',
      department: 'Cloud SecOps',
      status: 'APPROVED'
    });
    const uRec = userRepository.findByUsername(testUser)!;
    db.prepare('UPDATE users SET auth_email = ?, auth_email_verified = 1, auth_email_approved = 1 WHERE id = ?')
      .bind(userEmail, uRec.id)
      .run();

    const loginJson: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: testUser, password: testPwd })
    })).json();
    assert.strictEqual(loginJson.mfaRequired, true);
    assert.strictEqual(loginJson.emailMfaAvailable, true);
    assert.ok(!String(loginJson.emailMasked || '').includes('saidineshreddyp255'));

    // Intercept Gmail API send for backend dispatch test
    let sentMime = '';
    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
        const parsed = JSON.parse(init?.body || '{}');
        const b64 = String(parsed.raw || '').replace(/-/g, '+').replace(/_/g, '/');
        sentMime = Buffer.from(b64, 'base64').toString('utf8');
        return Promise.resolve(new Response(JSON.stringify({ id: 'express_email_otp_001' }), { status: 200 }));
      }
      return originalFetch(input, init);
    }) as any;

    const sendRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Gmail-Access-Token': 'ya29.express-sender-token'
      },
      body: JSON.stringify({
        mfaChallengeId: loginJson.mfaChallengeId,
        username: testUser,
        idempotencyKey: 'idem_express_1'
      })
    });
    const sendJson: any = await sendRes.json();
    assert.strictEqual(sendRes.status, 200);
    assert.strictEqual(sendJson.deliveryStatus, 'SENT');
    assert.strictEqual(sendJson.providerMessageId, 'express_email_otp_001');
    assert.strictEqual(sendJson.otp, undefined, 'API response must NEVER expose plaintext OTP');
    assert.ok(sentMime.includes(`To: ${userEmail}`));

    const otpMatch = sentMime.match(/Login Verification Code \(Single-Use\):\s*(\d{6})/);
    assert.ok(otpMatch && otpMatch[1]);

    const verifyJson: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: loginJson.mfaChallengeId,
        username: testUser,
        code: otpMatch[1],
        method: 'email_otp'
      })
    })).json();
    assert.strictEqual(verifyJson.success, true);
    assert.strictEqual(verifyJson.mfaMethod, 'email_otp');
    assert.ok(verifyJson.token);
    console.log('✔ PASS 1: Express /api/auth/mfa/dispatch-payload returns 410, /api/auth/mfa/email/send & email_otp verify work end-to-end');

    // =========================================================================
    // TEST 2: Cloudflare Worker Parity (/api/auth/mfa/email/send + email_otp verify + 410)
    // =========================================================================
    const workerDb = new PersistentSecurityDatabase(tmpWorkerDbPath);
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };
    const workerEnv = {
      ENVIRONMENT: 'development',
      ZERO_TRUST_ORIGIN: 'https://serverless-securityverification.ai.studio',
      JWT_SECRET: 'worker_gmail_test_jwt_secret_minimum_32_chars_2026',
      DB: createAsyncD1Adapter(workerDb)
    };

    try {
      const wLegacyRes = await worker.fetch(new Request('http://localhost/api/auth/mfa/dispatch-payload', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      }), workerEnv, ctx);
      assert.strictEqual(wLegacyRes.status, 410, 'Worker dispatch-payload must return HTTP 410 Gone');

      const wUser = `WorkerEmail_${Date.now()}`;
      const wPwd = `StrongWorker_${Date.now()}!`;
      const wEmail = `worker_ind_${Date.now()}@example.com`;
      const { salt, hash } = hashPassword(wPwd);
      workerDb.prepare(
        `INSERT INTO users (id, username, password_salt, password_hash, role, base_risk_score, status, mfa_enabled, mfa_enrolled, auth_email, auth_email_verified, auth_email_approved)
         VALUES ('usr_w_email', ?, ?, ?, 'Developer', 15, 'APPROVED', 1, 1, ?, 1, 1)`
      ).bind(wUser, salt, hash, wEmail).run();

      const wLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: wUser, password: wPwd })
      }), workerEnv, ctx)).json();
      assert.strictEqual(wLogin.emailMfaAvailable, true);

      let wMime = '';
      globalThis.fetch = ((input: any, init?: any) => {
        const url = typeof input === 'string' ? input : input.url;
        if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
          const parsed = JSON.parse(init?.body || '{}');
          const b64 = String(parsed.raw || '').replace(/-/g, '+').replace(/_/g, '/');
          wMime = Buffer.from(b64, 'base64').toString('utf8');
          return Promise.resolve(new Response(JSON.stringify({ id: 'worker_email_otp_001' }), { status: 200 }));
        }
        return originalFetch(input, init);
      }) as any;

      const wSendRes = await worker.fetch(new Request('http://localhost/api/auth/mfa/email/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Gmail-Access-Token': 'ya29.worker-sender-token'
        },
        body: JSON.stringify({
          mfaChallengeId: wLogin.mfaChallengeId,
          username: wUser,
          idempotencyKey: 'idem_worker_1'
        })
      }), workerEnv, ctx);
      const wSendJson: any = await wSendRes.json();
      assert.strictEqual(wSendRes.status, 200);
      assert.strictEqual(wSendJson.deliveryStatus, 'SENT');
      assert.ok(wMime.includes(`To: ${wEmail}`));

      const wOtp = wMime.match(/Login Verification Code \(Single-Use\):\s*(\d{6})/)![1];
      const wVerify: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mfaChallengeId: wLogin.mfaChallengeId,
          username: wUser,
          code: wOtp,
          method: 'email_otp'
        })
      }), workerEnv, ctx)).json();
      assert.strictEqual(wVerify.success, true);
      assert.strictEqual(wVerify.mfaMethod, 'email_otp');
      console.log('✔ PASS 2: Cloudflare Worker email MFA send & verify parity passed');
    } finally {
      workerDb.close();
    }

    // =========================================================================
    // TEST 3: MfaEnrollmentPanel Never Emails Recovery Codes or TOTP Secrets
    // =========================================================================
    const doc = installMinimalDomShim();
    const React = await import('react');
    const { createRoot } = await import('react-dom/client');
    const { ThemeProvider } = await import('../src/context/ThemeContext.tsx');
    const { MfaEnrollmentPanel } = await import('../src/components/MfaEnrollmentPanel.tsx');

    const secretSentinel = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const backupSentinel = ['ABCD-2345', 'EFGH-6789'];
    const mountEl = doc.createElement('div');
    doc.body.appendChild(mountEl);

    let gmailSendCalled = false;
    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url.includes('gmail.googleapis.com')) gmailSendCalled = true;
      return originalFetch(url.startsWith('http') ? url : `${baseUrl}${url}`, init);
    }) as any;

    const root = createRoot(mountEl);
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(MfaEnrollmentPanel, {
            enrollment: {
              username: testUser,
              secret: secretSentinel,
              provisioningUri: `otpauth://totp/ServerlessSecOps:${testUser}?secret=${secretSentinel}`,
              backupCodes: backupSentinel,
              issuer: 'ServerlessSecOps'
            }
          })
        )
      );
      await new Promise((r) => setTimeout(r, 40));
    });

    const initialText = mountEl.textContent;
    assert.ok(!initialText.includes(secretSentinel), 'Base32 TOTP secret must NEVER render in MfaEnrollmentPanel DOM');
    assert.ok(!initialText.includes('ABCD-2345'), 'Recovery codes stay masked until explicit Reveal click');
    assert.ok(!initialText.includes('saidineshreddyp255@gmail.com'), 'Admin designated email must NEVER appear in ordinary user enrollment panel');
    assert.strictEqual(mountEl.querySelectorAll('img').length, 0);
    assert.strictEqual(gmailSendCalled, false, 'MfaEnrollmentPanel must NEVER dispatch recovery codes or secrets via Gmail');

    const revealBtn = mountEl.querySelectorAll('button').find((b: any) => b.textContent.includes('Reveal Codes Once'));
    assert.ok(revealBtn, 'Protected Reveal Codes Once button must exist');
    await React.act(async () => {
      revealBtn!.click();
    });
    assert.ok(mountEl.textContent.includes('ABCD-2345'), 'Clicking Reveal Codes Once exposes codes in protected session view');

    await React.act(async () => {
      root.unmount();
    });
    doc.body.removeChild(mountEl);
    console.log('✔ PASS 3: MfaEnrollmentPanel protects recovery codes offline without ever emailing codes/secrets');
    console.log('\n🎉 ALL INDIVIDUAL EMAIL OTP & DELIVERY SECURITY TESTS PASSED!\n');
  } finally {
    globalThis.fetch = originalFetch;
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    try { db.close(); } catch {}
    for (const p of [tmpExpressDbPath, `${tmpExpressDbPath}-wal`, `${tmpExpressDbPath}-shm`, tmpWorkerDbPath, `${tmpWorkerDbPath}-wal`, `${tmpWorkerDbPath}-shm`]) {
      try { if (fs.existsSync(p)) fs.unlinkSync(p); } catch {}
    }
  }
}

runTests().catch((err) => {
  console.error('❌ Email MFA delivery test failed:', err);
  process.exit(1);
});
