/**
 * Regression Tests for Controlled P0/P1 Session Handling Repair (Local Application Only)
 *
 * Uses an isolated ephemeral SQLite database via SECURITY_DB_PATH so
 * /server/data/security_framework.sqlite remains completely untouched.
 */

import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpDbPath = `/tmp/test_p0_session_repair_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.sqlite`;
process.env.SECURITY_DB_PATH = tmpDbPath;

function installMinimalDomShim() {
  class MiniEvent {
    type: string;
    bubbles: boolean;
    cancelable: boolean;
    defaultPrevented = false;
    target: any = null;
    currentTarget: any = null;
    detail: any;
    constructor(type: string, init: any = {}) {
      this.type = type;
      this.bubbles = Boolean(init.bubbles);
      this.cancelable = Boolean(init.cancelable);
      this.detail = init.detail;
    }
    preventDefault() {
      if (this.cancelable) this.defaultPrevented = true;
    }
    stopPropagation() {
      // noop
    }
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
        const fragChildren = [...child.childNodes];
        for (const fc of fragChildren) {
          this.insertBefore(fc, ref);
        }
        return child;
      }
      if (child.parentNode) {
        child.parentNode.removeChild(child);
      }
      child.parentNode = this;
      if (!ref) {
        this.childNodes.push(child);
      } else {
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
      this.childNodes.forEach((c) => {
        c.parentNode = null;
      });
      this.childNodes = [];
      if (v !== '' && v !== null && v !== undefined) {
        this.appendChild(new MiniNode(3, '#text', this.ownerDocument).withText(String(v)));
      }
    }

    withText(t: string) {
      this._text = t;
      return this;
    }

    addEventListener(type: string, fn: any) {
      if (!fn) return;
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(fn);
    }

    removeEventListener(type: string, fn: any) {
      this.listeners.get(type)?.delete(fn);
    }

    dispatchEvent(event: any): boolean {
      event.target = event.target || this;
      let cur: MiniNode | null = this;
      while (cur) {
        event.currentTarget = cur;
        const handlers = cur.listeners.get(event.type);
        if (handlers) {
          for (const h of Array.from(handlers)) {
            h.call(cur, event);
          }
        }
        const propHandler = (cur as any)[`on${event.type}`];
        if (typeof propHandler === 'function') {
          propHandler.call(cur, event);
        }
        if (!event.bubbles) break;
        cur = cur.parentNode;
      }
      return !event.defaultPrevented;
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
    _value = '';
    _checked = false;
    disabled = false;
    selected = false;
    defaultSelected = false;
    selectedIndex = 0;
    type = '';
    scrollTop = 0;
    scrollHeight = 100;
    clientWidth = 800;
    clientHeight = 600;
    oninput: any = null;
    onchange: any = null;
    onsubmit: any = null;
    onclick: any = null;

    constructor(tagName: string, ownerDocument: any) {
      super(1, tagName.toUpperCase(), ownerDocument);
      this.tagName = tagName.toUpperCase();
    }

    get children() {
      return this.childNodes.filter((c): c is MiniElement => c.nodeType === 1);
    }

    get options() {
      const collect = (node: MiniElement): MiniElement[] => {
        const res: MiniElement[] = [];
        for (const ch of node.children) {
          if (ch.tagName === 'OPTION') res.push(ch);
          else res.push(...collect(ch));
        }
        return res;
      };
      return collect(this);
    }

    get className() {
      return this.attributes.get('class') || '';
    }
    set className(val: string) {
      this.attributes.set('class', String(val || ''));
    }

    classList = {
      add: (...tokens: string[]) => {
        const set = new Set((this.attributes.get('class') || '').split(/\s+/).filter(Boolean));
        tokens.forEach((t) => set.add(t));
        this.attributes.set('class', Array.from(set).join(' '));
      },
      remove: (...tokens: string[]) => {
        const set = new Set((this.attributes.get('class') || '').split(/\s+/).filter(Boolean));
        tokens.forEach((t) => set.delete(t));
        this.attributes.set('class', Array.from(set).join(' '));
      },
      contains: (token: string) => {
        return (this.attributes.get('class') || '').split(/\s+/).includes(token);
      },
      toggle: (token: string) => {
        if (this.classList.contains(token)) this.classList.remove(token);
        else this.classList.add(token);
      }
    };

    get value() {
      return this._value;
    }
    set value(v: any) {
      this._value = v === null || v === undefined ? '' : String(v);
    }

    get checked() {
      return this._checked;
    }
    set checked(v: boolean) {
      this._checked = Boolean(v);
    }

    set innerHTML(val: string) {
      if (!val) {
        this.childNodes.forEach((c) => {
          c.parentNode = null;
        });
        this.childNodes = [];
      }
    }
    get innerHTML() {
      return '';
    }

    setAttribute(name: string, val: any) {
      const s = String(val);
      this.attributes.set(name, s);
      if (name === 'value') this._value = s;
      if (name === 'disabled') this.disabled = s !== 'false';
      if (name === 'type') this.type = s;
    }
    getAttribute(name: string) {
      return this.attributes.has(name) ? this.attributes.get(name)! : null;
    }
    removeAttribute(name: string) {
      this.attributes.delete(name);
      if (name === 'disabled') this.disabled = false;
    }
    hasAttribute(name: string) {
      return this.attributes.has(name);
    }

    getBoundingClientRect() {
      return { left: 0, top: 0, right: 800, bottom: 600, width: 800, height: 600, x: 0, y: 0 };
    }
    getBBox() {
      return { x: 0, y: 0, width: 100, height: 40 };
    }
    getContext() {
      return null;
    }
    focus() {
      if (this.ownerDocument) this.ownerDocument.activeElement = this;
    }
    blur() {
      if (this.ownerDocument && this.ownerDocument.activeElement === this) {
        this.ownerDocument.activeElement = this.ownerDocument.body;
      }
    }
    click() {
      if (this.tagName === 'INPUT' && this.type === 'checkbox') {
        this._checked = !this._checked;
      }
      this.dispatchEvent(new MiniEvent('click', { bubbles: true, cancelable: true }));
    }

    querySelectorAll(selector: string): MiniElement[] {
      const results: MiniElement[] = [];
      const attrMatch = selector.match(/^([a-zA-Z0-9_-]*)\[([a-zA-Z0-9_-]+)(?:=["']([^"']*)["'])?\]$/);
      const tag = selector.toLowerCase();
      const visit = (node: MiniNode) => {
        for (const c of node.childNodes) {
          if (c instanceof MiniElement) {
            if (attrMatch) {
              const [, reqTag, attrName, attrVal] = attrMatch;
              const tagOk = !reqTag || c.tagName.toLowerCase() === reqTag.toLowerCase();
              const val = c.getAttribute(attrName);
              const attrOk = attrVal !== undefined ? val === attrVal : val !== null;
              if (tagOk && attrOk) results.push(c);
            } else if (c.tagName.toLowerCase() === tag) {
              results.push(c);
            }
            visit(c);
          }
        }
      };
      visit(this);
      return results;
    }
    querySelector(selector: string): MiniElement | null {
      return this.querySelectorAll(selector)[0] || null;
    }
  }

  class MiniDocument extends MiniNode {
    documentElement: MiniElement;
    head: MiniElement;
    body: MiniElement;
    activeElement: any = null;
    defaultView: any = globalThis;
    visibilityState = 'visible';
    location = { href: 'http://localhost:3000/', pathname: '/', search: '', hash: '' };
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
    createTextNode(text: string) {
      return new MiniNode(3, '#text', this).withText(String(text));
    }
    createComment(text: string) {
      return new MiniNode(8, '#comment', this).withText(String(text));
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

  class MiniIFrameElement extends MiniElement {}
  class MiniSVGElement extends MiniElement {}

  const doc = new MiniDocument();
  (doc as any).defaultView = globalThis;
  (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
  (globalThis as any).window = globalThis;
  (globalThis as any).location = doc.location;
  (globalThis as any).history = { replaceState: () => {}, pushState: () => {} };
  if (!(globalThis as any).CustomEvent) {
    (globalThis as any).CustomEvent = MiniEvent;
  }
  if (!(globalThis as any).addEventListener) (globalThis as any).addEventListener = () => {};
  if (!(globalThis as any).removeEventListener) (globalThis as any).removeEventListener = () => {};
  if (!(globalThis as any).dispatchEvent) (globalThis as any).dispatchEvent = () => true;
  if (!(globalThis as any).ResizeObserver) {
    (globalThis as any).ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
  if (!(globalThis as any).matchMedia) {
    (globalThis as any).matchMedia = (q: string) => ({
      matches: false,
      media: q,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {}
    });
  }
  if (!(globalThis as any).requestAnimationFrame) {
    (globalThis as any).requestAnimationFrame = (cb: Function) => setTimeout(() => cb(Date.now()), 16);
  }
  if (!(globalThis as any).cancelAnimationFrame) {
    (globalThis as any).cancelAnimationFrame = (id: any) => clearTimeout(id);
  }
  if (!(globalThis as any).getComputedStyle) {
    (globalThis as any).getComputedStyle = () => ({ getPropertyValue: () => '' });
  }
  (globalThis as any).document = doc;
  (globalThis as any).Document = MiniDocument;
  (globalThis as any).Node = MiniNode;
  (globalThis as any).Element = MiniElement;
  (globalThis as any).HTMLElement = MiniElement;
  (globalThis as any).HTMLInputElement = MiniElement;
  (globalThis as any).HTMLTextAreaElement = MiniElement;
  (globalThis as any).HTMLSelectElement = MiniElement;
  (globalThis as any).HTMLButtonElement = MiniElement;
  (globalThis as any).HTMLFormElement = MiniElement;
  (globalThis as any).HTMLAnchorElement = MiniElement;
  (globalThis as any).HTMLIFrameElement = MiniIFrameElement;
  (globalThis as any).SVGElement = MiniSVGElement;
  (globalThis as any).Event = MiniEvent;
  if (!(globalThis as any).navigator) {
    Object.defineProperty(globalThis, 'navigator', {
      value: { userAgent: 'node-test', onLine: true, clipboard: { writeText: async () => {} } },
      configurable: true
    });
  }
  if (!(globalThis as any).localStorage) {
    const store = new Map<string, string>();
    Object.defineProperty(globalThis, 'localStorage', {
      value: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => {
          store.set(k, String(v));
        },
        removeItem: (k: string) => {
          store.delete(k);
        },
        clear: () => store.clear()
      },
      configurable: true
    });
  }
  return { doc, MiniElement, MiniEvent };
}

async function runTests() {
  console.log('\n=== RUNNING P0/P1 SESSION HANDLING REPAIR REGRESSION SUITE ===\n');

  const { DatabaseSync } = await import('node:sqlite');
  const prodDbPath = path.resolve(process.cwd(), 'server/data/security_framework.sqlite');

  const expressMod = await import('express');
  const express = expressMod.default;
  const { db } = await import('../server/db.ts');
  const { authService } = await import('../server/services/auth.service.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { sessionRepository, SessionPersistenceError } = await import('../server/repositories/session.repository.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { signJwt, generateTotpSecret, computeTotp, hashPassword } = await import('../server/utils/crypto.ts');

  const { doc } = installMinimalDomShim();
  const React = await import('react');
  const { createRoot } = await import('react-dom/client');
  const { useRealtimeMonitor } = await import('../src/hooks/useRealtimeMonitor.ts');
  const { setActiveAuthToken, getActiveAuthToken } = await import('../src/utils/authTokenStore.ts');
  const { AnomalyAlertBanner, deriveBlockedAlertMetadata } = await import('../src/components/AnomalyAlertBanner.tsx');
  const { ThemeProvider } = await import('../src/context/ThemeContext.tsx');
  const { default: App } = await import('../src/App.tsx');

  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use(requestIdMiddleware);
  app.use('/api', rootRouter);
  app.use(errorHandlerMiddleware);

  const server = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const originalFetch = globalThis.fetch;
  const originalEventSource = (globalThis as any).EventSource;
  const originalSetInterval = globalThis.setInterval;

  try {
    // =========================================================================
    // TEST 1: Missing, Expired, Revoked & Epoch-Invalidated Sessions Return 401
    // =========================================================================
    const adminUser = userRepository.findByUsername('secops_admin');
    assert.ok(adminUser, 'Seeded secops_admin user must exist in isolated test DB');

    // 1A. Valid JWT without a persisted session row -> 401 AUTH_SESSION_MISSING
    const orphanJwt = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: `jti_missing_${crypto.randomBytes(6).toString('hex')}`,
      expiresInSeconds: 3600
    });
    const missingRes = await originalFetch(`${baseUrl}/api/system/overview`, {
      headers: { Authorization: `Bearer ${orphanJwt}` }
    });
    assert.strictEqual(missingRes.status, 401, 'Missing session must return HTTP 401');
    const missingJson: any = await missingRes.json();
    assert.strictEqual(missingJson.errorCode, 'AUTH_SESSION_MISSING');

    // 1B. Expired persisted session -> 401 AUTH_SESSION_EXPIRED
    const expiredJwt = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: `jti_exp_${crypto.randomBytes(6).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      token: expiredJwt,
      expiresInSeconds: -60
    });
    const expRes = await originalFetch(`${baseUrl}/api/system/overview`, {
      headers: { Authorization: `Bearer ${expiredJwt}` }
    });
    assert.strictEqual(expRes.status, 401, 'Expired session must return HTTP 401');
    const expJson: any = await expRes.json();
    assert.strictEqual(expJson.errorCode, 'AUTH_SESSION_EXPIRED');

    // 1C. Revoked persisted session -> 401 AUTH_TOKEN_REVOKED
    const revokedJwt = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: `jti_rev_${crypto.randomBytes(6).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      token: revokedJwt,
      expiresInSeconds: 3600
    });
    sessionRepository.revoke({ token: revokedJwt, revokedBy: 'test_harness', reason: 'P0 test revocation' });
    const revRes = await originalFetch(`${baseUrl}/api/system/overview`, {
      headers: { Authorization: `Bearer ${revokedJwt}` }
    });
    assert.strictEqual(revRes.status, 401, 'Revoked session must return HTTP 401');
    const revJson: any = await revRes.json();
    assert.strictEqual(revJson.errorCode, 'AUTH_TOKEN_REVOKED');

    // 1D. Epoch-invalidated session -> 401 ADMIN_SESSION_EPOCH_INVALIDATED
    const epochJwt = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: `jti_epoch_${crypto.randomBytes(6).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      token: epochJwt,
      expiresInSeconds: 3600
    });
    const prevEpoch = sessionRepository.getCurrentGlobalEpoch();
    db.prepare(
      "INSERT OR REPLACE INTO admin_perimeter_config (id, panic_revocation_epoch, updated_at, updated_by) VALUES ('primary', ?, ?, 'test_harness')"
    )
      .bind(prevEpoch + 1, new Date().toISOString())
      .run();
    try {
      const epochRes = await originalFetch(`${baseUrl}/api/system/overview`, {
        headers: { Authorization: `Bearer ${epochJwt}` }
      });
      assert.strictEqual(epochRes.status, 401, 'Epoch-invalidated session must return HTTP 401');
      const epochJson: any = await epochRes.json();
      assert.strictEqual(epochJson.errorCode, 'ADMIN_SESSION_EPOCH_INVALIDATED');
    } finally {
      db.prepare("UPDATE admin_perimeter_config SET panic_revocation_epoch = ? WHERE id = 'primary'")
        .bind(prevEpoch)
        .run();
    }
    console.log('✔ PASS 1: Missing, expired, revoked, and epoch-invalidated sessions return explicit 401 codes');

    // =========================================================================
    // TEST 2: Atomic Session Persistence & Fail-Closed Login/MFA Verification
    // =========================================================================
    const atomicUname = `p0_atomic_${Date.now()}`;
    const atomicPwd = `AtomicPwd_${Date.now()}!9`;
    const createdAtomicUser = userRepository.create({
      username: atomicUname,
      password: atomicPwd,
      role: 'Developer',
      base_risk_score: 10,
      status: 'APPROVED'
    });
    const totpSecret = generateTotpSecret(20);
    db.prepare('UPDATE users SET mfa_secret = ?, totp_enrolled = 1, mfa_enrolled = 1, mfa_enabled = 1, last_totp_step = 0 WHERE id = ?')
      .bind(totpSecret, createdAtomicUser.id)
      .run();
    const nonMfaUname = `p0_nomfa_${Date.now()}`;
    const nonMfaPwd = `NoMfaPwd_${Date.now()}!9`;
    const createdNonMfaUser = userRepository.create({
      username: nonMfaUname,
      password: nonMfaPwd,
      role: 'Developer',
      base_risk_score: 10,
      status: 'APPROVED'
    });
    db.prepare('UPDATE users SET mfa_enabled = 0 WHERE id = ?').bind(createdNonMfaUser.id).run();

    // Inject trigger causing second insert (active_sessions) to abort after first insert (sessions)
    db.exec(`
      CREATE TRIGGER IF NOT EXISTS fail_active_sessions_insert
      BEFORE INSERT ON active_sessions
      BEGIN
        SELECT RAISE(ABORT, 'SQLITE_INTERNAL_TRIGGER_SECRET_LEAK_GUARD');
      END;
    `);

    try {
      // 2A. sessionRepository.createSession rolls back `sessions` row atomically & throws SessionPersistenceError
      const failingToken = signJwt({
        sub: createdAtomicUser.id,
        username: createdAtomicUser.username,
        role: createdAtomicUser.role,
        jti: `jti_atomic_fail_${crypto.randomBytes(4).toString('hex')}`,
        expiresInSeconds: 3600
      });
      assert.throws(
        () =>
          sessionRepository.createSession({
            userId: createdAtomicUser.id,
            username: createdAtomicUser.username,
            role: createdAtomicUser.role,
            token: failingToken,
            expiresInSeconds: 3600
          }),
        (err: any) =>
          err instanceof SessionPersistenceError &&
          !String(err.message).includes('SQLITE_INTERNAL_TRIGGER_SECRET_LEAK_GUARD')
      );
      const orphanSessionCount = (
        db.prepare('SELECT COUNT(*) as c FROM sessions WHERE session_token = ?').bind(failingToken).first() as any
      ).c;
      const orphanActiveCount = (
        db.prepare('SELECT COUNT(*) as c FROM active_sessions WHERE token = ?').bind(failingToken).first() as any
      ).c;
      assert.strictEqual(Number(orphanSessionCount), 0, 'Atomic rollback must prevent orphan rows in sessions');
      assert.strictEqual(Number(orphanActiveCount), 0, 'active_sessions must remain empty on rollback');

      // 2B. authService.completeLoginSession fails closed without issuing JWT or updating last_login_at
      const lastLoginBefore = userRepository.findById(createdAtomicUser.id)?.last_login_at ?? null;
      assert.throws(
        () => authService.completeLoginSession(userRepository.findById(createdAtomicUser.id)!),
        (err: any) =>
          err instanceof SessionPersistenceError &&
          !String(err.message).includes('SQLITE_INTERNAL_TRIGGER_SECRET_LEAK_GUARD')
      );
      assert.strictEqual(
        userRepository.findById(createdAtomicUser.id)?.last_login_at ?? null,
        lastLoginBefore,
        'last_login_at must not update when session persistence fails'
      );

      // 2C. Full login -> verifyMfa fails closed with 503 SESSION_PERSISTENCE_FAILED and no JWT/raw error
      const mfaStep1 = await authService.login({ username: atomicUname, password: atomicPwd });
      assert.strictEqual(mfaStep1.status, 'MFA_REQUIRED');
      const validTotpCode = computeTotp(totpSecret, 0);
      const mfaStep2 = await authService.verifyMfa({
        mfaChallengeId: mfaStep1.mfaChallengeId!,
        code: validTotpCode,
        method: 'authenticator'
      });
      assert.strictEqual(mfaStep2.success, false, 'verifyMfa must not succeed when session persistence fails');
      assert.strictEqual(mfaStep2.statusCode, 503);
      assert.strictEqual(mfaStep2.errorCode, 'SESSION_PERSISTENCE_FAILED');
      assert.strictEqual(mfaStep2.token, undefined, 'No JWT may be returned when session persistence fails');
      assert.ok(
        !String(mfaStep2.error || '').includes('SQLITE_INTERNAL_TRIGGER_SECRET_LEAK_GUARD'),
        'Sanitized error must not leak internal SQLite errors'
      );

      // 2D. Non-MFA login branch also fails closed with sanitized error and no JWT
      const nonMfaFail = await authService.login({ username: nonMfaUname, password: nonMfaPwd });
      assert.strictEqual(nonMfaFail.status, 'REJECTED');
      assert.strictEqual(nonMfaFail.token, undefined);
      assert.ok(
        !String(nonMfaFail.error || '').includes('SQLITE_INTERNAL_TRIGGER_SECRET_LEAK_GUARD'),
        'Non-MFA failure must not leak internal SQLite errors'
      );
    } finally {
      db.exec('DROP TRIGGER IF EXISTS fail_active_sessions_insert;');
    }

    // 2E. Normal login after trigger removal persists BOTH sessions & active_sessions cleanly
    const freshStep1 = await authService.login({ username: atomicUname, password: atomicPwd });
    assert.strictEqual(freshStep1.status, 'MFA_REQUIRED');
    const freshCode = computeTotp(totpSecret, 1);
    const freshStep2 = await authService.verifyMfa({
      mfaChallengeId: freshStep1.mfaChallengeId!,
      code: freshCode,
      method: 'authenticator'
    });
    assert.strictEqual(freshStep2.success, true, 'verifyMfa must succeed once DB persistence succeeds');
    assert.ok(freshStep2.token, 'JWT must be issued when both tables persist');
    const persistedS = db.prepare('SELECT status FROM sessions WHERE session_token = ?').bind(freshStep2.token).first() as any;
    const persistedA = db
      .prepare('SELECT revoked, username FROM active_sessions WHERE token = ?')
      .bind(freshStep2.token)
      .first() as any;
    assert.strictEqual(persistedS?.status, 'active');
    assert.strictEqual(persistedA?.revoked, 0);
    assert.strictEqual(persistedA?.username, atomicUname);

    const devAuditRes = await originalFetch(`${baseUrl}/api/v1/audit/logs?limit=5`, {
      headers: { Authorization: `Bearer ${freshStep2.token}` }
    });
    assert.strictEqual(devAuditRes.status, 200, 'Persisted Developer session must authenticate scoped logs route');
    console.log('✔ PASS 2: Atomic transaction rollback & fail-closed login/MFA verification verified');

    // =========================================================================
    // TEST 3: useRealtimeMonitor Polling Loop Stops Immediately on 401 & Recovers After Valid Login
    // =========================================================================
    class MockEventSource {
      url: string;
      readyState = 0;
      onopen: any = null;
      onmessage: any = null;
      onerror: any = null;
      constructor(url: string) {
        this.url = url;
        setTimeout(() => {
          this.onerror?.({ type: 'error' });
        }, 5);
      }
      close() {
        this.readyState = 2;
      }
    }
    (globalThis as any).EventSource = MockEventSource;

    let overviewPollHits = 0;
    let scopedPollHits = 0;
    globalThis.fetch = ((input: any, init?: any) => {
      const urlStr = typeof input === 'string' ? input : input.url;
      if (urlStr.startsWith('/api/system/overview')) overviewPollHits += 1;
      if (urlStr.startsWith('/api/v1/audit/logs')) scopedPollHits += 1;
      const target = urlStr.startsWith('/') ? `${baseUrl}${urlStr}` : urlStr;
      return originalFetch(target, init);
    }) as any;

    setActiveAuthToken(orphanJwt);
    const invalidationEvents: any[] = [];
    const rtContainer = doc.createElement('div');
    doc.body.appendChild(rtContainer);
    const rtRoot = createRoot(rtContainer as any);

    function RealtimeProbe({ valid }: { valid: boolean }) {
      const state = useRealtimeMonitor({
        isAuthenticated: valid,
        onAuthInvalidated: (info) => {
          invalidationEvents.push(info);
        },
        pollingIntervalMs: 40,
        initialReconnectDelayMs: 5000,
        maxReconnectDelayMs: 5000
      });
      return React.createElement('div', { 'data-status': state.connectionStatus }, state.connectionStatus);
    }

    await React.act(async () => {
      rtRoot.render(React.createElement(RealtimeProbe, { valid: true }));
    });

    // Wait for initial EventSource failure -> POLLING_FALLBACK -> 1st poll hitting 401
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 90));
    });

    assert.strictEqual(overviewPollHits, 1, 'Polling fallback must hit /api/system/overview once before stopping on 401');
    assert.strictEqual(invalidationEvents.length, 1, 'onAuthInvalidated must fire once on 401');
    assert.strictEqual(invalidationEvents[0].errorCode, 'AUTH_SESSION_MISSING');
    assert.strictEqual(getActiveAuthToken(), null, 'Active auth token must be cleared synchronously on 401');

    // Transition React parent prop to unauthenticated (matching App handleAuthInvalidation)
    await React.act(async () => {
      rtRoot.render(React.createElement(RealtimeProbe, { valid: false }));
      await new Promise((r) => setTimeout(r, 220));
    });
    assert.strictEqual(
      overviewPollHits,
      1,
      'Zero subsequent /api/system/overview polling calls allowed after 401 across multiple 40ms intervals'
    );
    assert.strictEqual(scopedPollHits, 0);

    // Re-authenticate with a valid persisted admin session and confirm clean 200 polling
    const validAdminJwt = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: `jti_valid_adm_${crypto.randomBytes(6).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      token: validAdminJwt,
      expiresInSeconds: 3600
    });
    setActiveAuthToken(validAdminJwt);

    await React.act(async () => {
      rtRoot.unmount();
    });
    doc.body.removeChild(rtContainer);

    // Verify Developer scoped 401 fallback branch in useRealtimeMonitor too
    overviewPollHits = 0;
    scopedPollHits = 0;
    const rtContainer2 = doc.createElement('div');
    doc.body.appendChild(rtContainer2);
    const rtRoot2 = createRoot(rtContainer2 as any);
    let devInvalidated = 0;
    function RealtimeDevProbe() {
      const state = useRealtimeMonitor({
        isAuthenticated: true,
        onAuthInvalidated: () => {
          devInvalidated += 1;
        },
        pollingIntervalMs: 40,
        initialReconnectDelayMs: 5000,
        maxReconnectDelayMs: 5000
      });
      return React.createElement('div', null, state.connectionStatus);
    }
    setActiveAuthToken(validAdminJwt);
    // Simulate server returning 403 on overview then 401 on scoped audit logs
    globalThis.fetch = ((input: any, init?: any) => {
      const urlStr = typeof input === 'string' ? input : input.url;
      if (urlStr.startsWith('/api/system/overview')) {
        overviewPollHits += 1;
        return Promise.resolve(new Response(JSON.stringify({ error: 'Forbidden' }), { status: 403 }));
      }
      if (urlStr.startsWith('/api/v1/audit/logs')) {
        scopedPollHits += 1;
        return Promise.resolve(
          new Response(JSON.stringify({ errorCode: 'AUTH_SESSION_MISSING', detail: 'Missing session' }), { status: 401 })
        );
      }
      const target = urlStr.startsWith('/') ? `${baseUrl}${urlStr}` : urlStr;
      return originalFetch(target, init);
    }) as any;

    await React.act(async () => {
      rtRoot2.render(React.createElement(RealtimeDevProbe));
    });
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 200));
    });
    assert.strictEqual(overviewPollHits, 1);
    assert.strictEqual(scopedPollHits, 1, 'Scoped audit logs 401 must immediately stop polling fallback');
    assert.strictEqual(devInvalidated, 1);
    assert.strictEqual(getActiveAuthToken(), null);
    await React.act(async () => {
      rtRoot2.unmount();
    });
    doc.body.removeChild(rtContainer2);
    console.log('✔ PASS 3: useRealtimeMonitor polling fallback stops cleanly on 401 (both overview & scoped audit logs)');

    // =========================================================================
    // TEST 4: Full <App /> Mount — Both 4s Loops Stop on 401, Show Reauth Notice & Recover After Fresh Login
    // =========================================================================
    const uiAdminPwd = `AdminLogin_${Date.now()}!9`;
    const adminTotpSecret = generateTotpSecret(20);
    const { salt: admSalt, hash: admHash } = hashPassword(uiAdminPwd);
    db.prepare(
      'UPDATE users SET password_salt = ?, password_hash = ?, mfa_secret = ?, totp_enrolled = 1, mfa_enrolled = 1, mfa_enabled = 1, last_totp_step = 0 WHERE username = ?'
    )
      .bind(admSalt, admHash, adminTotpSecret, 'secops_admin')
      .run();

    // Scale 4000ms overview polling interval down to 45ms solely inside this test block
    (globalThis as any).setInterval = ((fn: any, ms?: number, ...args: any[]) => {
      const scaled = ms === 4000 ? 45 : ms;
      return originalSetInterval(fn, scaled, ...args);
    }) as any;

    let appOverviewCalls = 0;
    let forceSimulateNextOverview401 = false;
    globalThis.fetch = (async (input: any, init?: any) => {
      const urlStr = typeof input === 'string' ? input : input.url;
      if (urlStr.startsWith('/api/system/overview')) {
        appOverviewCalls += 1;
        if (forceSimulateNextOverview401) {
          // Delete active sessions for secops_admin in temp DB so real Express server returns 401 AUTH_SESSION_MISSING!
          db.prepare('DELETE FROM active_sessions WHERE username = ?').bind('secops_admin').run();
          db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(adminUser.id).run();
          forceSimulateNextOverview401 = false;
        }
      }
      const target = urlStr.startsWith('/') ? `${baseUrl}${urlStr}` : urlStr;
      return originalFetch(target, init);
    }) as any;

    // Fresh App container — initially unauthenticated: ZERO overview requests on mount
    const appContainer = doc.createElement('div');
    doc.body.appendChild(appContainer);
    const appRoot = createRoot(appContainer as any);
    setActiveAuthToken(null);

    await React.act(async () => {
      appRoot.render(React.createElement(ThemeProvider, null, React.createElement(App)));
    });
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 120));
    });
    assert.strictEqual(appOverviewCalls, 0, 'Unauthenticated App mount must make zero /api/system/overview requests');

    // Sign in via ZeroTrustLoginGateway UI (Factor 1: username/password -> Factor 2: Authenticator TOTP)
    const gatewayUserInput = appContainer.querySelectorAll('input').find((el) =>
      String(el.getAttribute('placeholder') || '').toLowerCase().includes('username') ||
      el.type === 'text'
    );
    const gatewayPassInput = appContainer.querySelectorAll('input').find((el) => el.type === 'password');
    assert.ok(gatewayUserInput && gatewayPassInput, 'ZeroTrustLoginGateway username & password inputs must render');

    const inputProtoSetter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(gatewayUserInput), 'value')?.set;
    await React.act(async () => {
      inputProtoSetter?.call(gatewayUserInput, 'secops_admin');
      gatewayUserInput!.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      gatewayUserInput!.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));

      inputProtoSetter?.call(gatewayPassInput, uiAdminPwd);
      gatewayPassInput!.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      gatewayPassInput!.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
    });

    const gatewayForm = appContainer.querySelector('form');
    assert.ok(gatewayForm, 'ZeroTrustLoginGateway login form must exist');
    await React.act(async () => {
      gatewayForm!.dispatchEvent(new (globalThis as any).Event('submit', { bubbles: true, cancelable: true }));
      await new Promise((r) => setTimeout(r, 100));
    });

    // Switch MFA challenge to Authenticator App & submit genuine TOTP code
    const mfaAuthTab = appContainer.querySelectorAll('button').find((b) => b.textContent.includes('Authenticator App'));
    assert.ok(mfaAuthTab, 'Authenticator App MFA tab must appear after Factor 1');
    await React.act(async () => {
      mfaAuthTab!.click();
      await new Promise((r) => setTimeout(r, 40));
    });

    const mfaCodeInput = appContainer.querySelectorAll('input').find((el) =>
      String(el.getAttribute('inputmode') || '') === 'numeric' ||
      String(el.getAttribute('placeholder') || '').includes('000000') ||
      el.type === 'text'
    );
    assert.ok(mfaCodeInput, '6-digit TOTP input must render');
    const otp1 = computeTotp(adminTotpSecret, 0);
    await React.act(async () => {
      inputProtoSetter?.call(mfaCodeInput, otp1);
      mfaCodeInput!.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      mfaCodeInput!.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
    });

    const verifyMfaBtn = appContainer.querySelectorAll('button').find((b) =>
      b.textContent.includes('Verify & Authorize Zero-Trust Session')
    );
    assert.ok(verifyMfaBtn, 'MFA Verify button must render');
    await React.act(async () => {
      verifyMfaBtn!.click();
      await new Promise((r) => setTimeout(r, 140));
    });

    assert.ok(appOverviewCalls >= 1, 'Authenticated admin session must actively fetch /api/system/overview');
    assert.ok(getActiveAuthToken(), 'Authenticated session must populate active auth token');

    // Now delete the admin session server-side before next 45ms overview tick -> triggers real 401 AUTH_SESSION_MISSING!
    forceSimulateNextOverview401 = true;
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 120));
    });

    const callsRightAfter401 = appOverviewCalls;
    const textAfter401 = appContainer.textContent;
    assert.ok(
      textAfter401.includes('AUTH_SESSION_MISSING'),
      'App must display clear reauthentication notice identifying AUTH_SESSION_MISSING'
    );
    assert.strictEqual(getActiveAuthToken(), null, 'App must clear active auth token after 401');

    // Wait across multiple polling intervals (220ms ~= 5 ticks at 45ms) — ZERO new overview requests may fire!
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 220));
    });
    assert.strictEqual(
      appOverviewCalls,
      callsRightAfter401,
      'Both App overview interval and useRealtimeMonitor polling must completely stop after 401 AUTH_SESSION_MISSING'
    );

    // Re-login cleanly via Gateway & verify notice clears + polling resumes with 200 OK
    const reUserInput = appContainer.querySelectorAll('input').find((el) => el.type === 'text');
    const rePassInput = appContainer.querySelectorAll('input').find((el) => el.type === 'password');
    assert.ok(reUserInput && rePassInput, 'Login gateway inputs must be visible again after 401 invalidation');
    await React.act(async () => {
      inputProtoSetter?.call(reUserInput, 'secops_admin');
      reUserInput!.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      reUserInput!.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
      inputProtoSetter?.call(rePassInput, uiAdminPwd);
      rePassInput!.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      rePassInput!.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
    });
    const reForm = appContainer.querySelector('form')!;
    await React.act(async () => {
      reForm.dispatchEvent(new (globalThis as any).Event('submit', { bubbles: true, cancelable: true }));
      await new Promise((r) => setTimeout(r, 100));
    });
    const reAuthTab = appContainer.querySelectorAll('button').find((b) => b.textContent.includes('Authenticator App'))!;
    await React.act(async () => {
      reAuthTab.click();
      await new Promise((r) => setTimeout(r, 40));
    });
    const reCodeInput = appContainer.querySelectorAll('input').find((el) =>
      String(el.getAttribute('inputmode') || '') === 'numeric' ||
      String(el.getAttribute('placeholder') || '').includes('000000') ||
      el.type === 'text'
    )!;
    const otp2 = computeTotp(adminTotpSecret, 1);
    await React.act(async () => {
      inputProtoSetter?.call(reCodeInput, otp2);
      reCodeInput.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      reCodeInput.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
    });
    const reVerifyBtn = appContainer.querySelectorAll('button').find((b) =>
      b.textContent.includes('Verify & Authorize Zero-Trust Session')
    )!;
    await React.act(async () => {
      reVerifyBtn.click();
      await new Promise((r) => setTimeout(r, 140));
    });
    assert.ok(
      appOverviewCalls > callsRightAfter401,
      'Polling must cleanly resume after re-establishing a valid authenticated session'
    );
    assert.ok(
      !appContainer.textContent.includes('AUTH_SESSION_MISSING'),
      'Reauthentication notice must clear after successful login'
    );

    await React.act(async () => {
      appRoot.unmount();
    });
    doc.body.removeChild(appContainer);
    console.log('✔ PASS 4: Full <App /> verified — both polling loops stop after 401, show notice, and resume after valid login');

    // =========================================================================
    // TEST 5: AnomalyAlertBanner & deriveBlockedAlertMetadata Accuracy
    // =========================================================================
    const sessionMissingMeta = deriveBlockedAlertMetadata({
      event_type: 'SESSION_MISSING',
      reason: '[SESSION MISSING] No active session found for secops_admin on GET /api/system/overview.',
      calculated_risk: 65
    });
    assert.strictEqual(sessionMissingMeta.httpStatus, 401);
    assert.ok(sessionMissingMeta.mitigation.includes('HTTP 401 (SESSION_MISSING)'));
    assert.ok(!sessionMissingMeta.mitigation.toLowerCase().includes('cloudflare'));

    const rbacMeta = deriveBlockedAlertMetadata({
      event_type: 'RBAC_VIOLATION',
      reason: 'Unauthorized Role Clearance',
      calculated_risk: 85
    });
    assert.strictEqual(rbacMeta.httpStatus, 403);
    assert.ok(rbacMeta.mitigation.includes('HTTP 403 (RBAC_VIOLATION)'));
    assert.ok(!rbacMeta.mitigation.toLowerCase().includes('cloudflare'));

    const rateMeta = deriveBlockedAlertMetadata({
      event_type: 'ABNORMAL_REQUEST_RATE',
      reason: 'Rate limit exceeded',
      calculated_risk: 72
    });
    assert.strictEqual(rateMeta.httpStatus, 429);
    assert.ok(rateMeta.mitigation.includes('HTTP 429 (ABNORMAL_REQUEST_RATE)'));

    const cfEdgeMeta = deriveBlockedAlertMetadata({
      event_type: 'CLOUDFLARE_ACCESS_DENIED',
      reason: 'Cloudflare Access Cf-Access-Jwt-Assertion missing',
      calculated_risk: 95
    });
    assert.strictEqual(cfEdgeMeta.httpStatus, 403);
    assert.ok(cfEdgeMeta.mitigation.includes('Cloudflare Access Edge Policy'));

    // Mount AnomalyAlertBanner with a derived SESSION_MISSING alert & inspect rendered mitigation text
    const bannerContainer = doc.createElement('div');
    doc.body.appendChild(bannerContainer);
    const bannerRoot = createRoot(bannerContainer as any);
    await React.act(async () => {
      bannerRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AnomalyAlertBanner, {
            alerts: [
              {
                id: 'alrt_session_missing_1',
                timestamp: new Date().toISOString(),
                severity: 'CRITICAL',
                type: 'SESSION_MISSING',
                username: 'secops_admin',
                endpoint: 'GET /api/system/overview',
                message: '[SESSION MISSING] No active session found for secops_admin.',
                riskScore: 65,
                mitigation: sessionMissingMeta.mitigation,
                acknowledged: false
              }
            ],
            onAcknowledgeAlert: () => {}
          })
        )
      );
    });
    const bannerText = bannerContainer.textContent;
    assert.ok(bannerText.includes('HTTP 401 (SESSION_MISSING)'));
    assert.ok(bannerText.includes('recorded the following blocked events:'));
    assert.ok(!bannerText.includes('Cloudflare Edge Interceptor 403 Suspended'));
    assert.ok(!bannerText.includes('intercepted anomalous behavior at edge firewall:'));

    await React.act(async () => {
      bannerRoot.unmount();
    });
    doc.body.removeChild(bannerContainer);
    console.log('✔ PASS 5: AnomalyAlertBanner & deriveBlockedAlertMetadata emit accurate HTTP 401/403/429 labels without false Cloudflare attribution');

    // Confirm isolated test DB is in /tmp and none of our test artifacts exist in production SQLite (read-only check)
    assert.ok(fs.existsSync(tmpDbPath), 'Isolated ephemeral test database must exist in /tmp');
    if (fs.existsSync(prodDbPath)) {
      const prodRo = new DatabaseSync(prodDbPath, { readOnly: true });
      try {
        const leakedUsers = (
          prodRo.prepare("SELECT COUNT(*) as c FROM users WHERE username LIKE 'p0_atomic_%' OR username LIKE 'p0_nomfa_%'").get() as any
        ).c;
        const leakedSessions = (
          prodRo.prepare("SELECT COUNT(*) as c FROM active_sessions WHERE revoked_by = 'test_harness'").get() as any
        ).c;
        assert.strictEqual(Number(leakedUsers), 0, 'Test users must never be written to production SQLite');
        assert.strictEqual(Number(leakedSessions), 0, 'Test sessions must never be written to production SQLite');
      } finally {
        prodRo.close();
      }
    }
    console.log('✔ PASS 6: Verified test database isolation (/tmp only; zero test artifacts in server/data/security_framework.sqlite)\n');
  } finally {
    globalThis.fetch = originalFetch;
    (globalThis as any).EventSource = originalEventSource;
    (globalThis as any).setInterval = originalSetInterval;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    try {
      db.close();
    } catch {
      // ignore
    }
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        if (fs.existsSync(tmpDbPath + suffix)) fs.unlinkSync(tmpDbPath + suffix);
      } catch {
        // ignore
      }
    }
  }
}

runTests().catch((err) => {
  console.error('❌ P0 Session Handling Repair tests failed:', err);
  process.exit(1);
});
