/**
 * Recovery-Code Concurrency & Retry Safety, Persistent Local D1 Restart Check,
 * and UI + Real-Time (Spinner, Tab Switching, Approval Polling, SSE Reconnect) Suite
 *
 * Uses an isolated ephemeral SQLite file via SECURITY_DB_PATH so
 * /server/data/security_framework.sqlite remains completely untouched.
 */

import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpExpressDbPath = `/tmp/test_rr_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerPersistDbPath = `/tmp/test_rr_worker_d1_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
process.env.SECURITY_DB_PATH = tmpExpressDbPath;

// ============================================================================
// Lightweight Node DOM Shim for Real React 19 + Hooks + UI Component Mounting
// ============================================================================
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
    stopPropagation() {
      // noop for single-node harness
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
      this.childNodes.forEach((c) => { c.parentNode = null; });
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
        this.childNodes.forEach((c) => { c.parentNode = null; });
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
    location = { href: 'http://localhost:3000/' };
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
  if (!(globalThis as any).addEventListener) (globalThis as any).addEventListener = () => {};
  if (!(globalThis as any).removeEventListener) (globalThis as any).removeEventListener = () => {};
  if (!(globalThis as any).dispatchEvent) (globalThis as any).dispatchEvent = () => true;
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
      value: { userAgent: 'node-test', clipboard: { writeText: async () => {} } },
      configurable: true
    });
  }
  if (!(globalThis as any).localStorage) {
    const store = new Map<string, string>();
    Object.defineProperty(globalThis, 'localStorage', {
      value: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => { store.set(k, String(v)); },
        removeItem: (k: string) => { store.delete(k); },
        clear: () => store.clear()
      },
      configurable: true
    });
  }
  return { doc, MiniElement, MiniEvent };
}

function createAsyncD1Adapter(sqliteDb: any) {
  return {
    prepare(sql: string) {
      let params: any[] = [];
      const boundStmt = {
        bind(...args: any[]) {
          params = args;
          return boundStmt;
        },
        async first<T = any>(colName?: string): Promise<T | null> {
          return sqliteDb.prepare(sql).bind(...params).first(colName);
        },
        async all<T = any>(): Promise<{ results: T[]; success: boolean }> {
          return sqliteDb.prepare(sql).bind(...params).all();
        },
        async run(): Promise<{ success: boolean; meta: { changes: number; last_row_id: number | bigint }; changes: number }> {
          const res = sqliteDb.prepare(sql).bind(...params).run();
          return {
            success: res.success,
            changes: res.changes,
            meta: { changes: res.changes, last_row_id: res.lastRowId }
          };
        }
      };
      return boundStmt;
    }
  };
}

async function runTests() {
  console.log('\n=== RUNNING RECOVERY-CODE CONCURRENCY, LOCAL D1 PERSISTENCE & UI/REALTIME TESTS ===\n');

  const { DatabaseSync } = await import('node:sqlite');
  const expressMod = await import('express');
  const express = expressMod.default;
  const { PersistentSecurityDatabase, db } = await import('../server/db.ts');
  const { authService } = await import('../server/services/auth.service.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { sessionRepository } = await import('../server/repositories/session.repository.ts');
  const { policyRepository } = await import('../server/repositories/policy.repository.ts');
  const { auditRepository } = await import('../server/repositories/audit.repository.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { hashPassword, signJwt } = await import('../server/utils/crypto.ts');
  const { default: worker } = await import('../src/worker.ts');

  // Install DOM shim before importing React + components
  const { doc } = installMinimalDomShim();
  const React = await import('react');
  const { createRoot } = await import('react-dom/client');
  const { MfaVerificationCard } = await import('../src/components/MfaVerificationCard.tsx');
  const { AuthModal } = await import('../src/components/AuthModal.tsx');
  const { SidebarNavigation } = await import('../src/components/SidebarNavigation.tsx');
  const { useRealtimeMonitor } = await import('../src/hooks/useRealtimeMonitor.ts');
  const { ThemeProvider } = await import('../src/context/ThemeContext.tsx');
  const { ThreatHeatmap, buildHeatmapModel } = await import('../src/components/ThreatHeatmap.tsx');
  const { UserDatabaseModal } = await import('../src/components/UserDatabaseModal.tsx');
  const { EmailMfaVerification } = await import('../src/components/EmailMfaVerification.tsx');
  const { PersonalEmailMfaCard } = await import('../src/components/PersonalEmailMfaCard.tsx');
  const {
    AuthenticatorQrComponent,
    parseTotpQrPayload,
    computeBrowserTotpCode
  } = await import('../src/components/AuthenticatorQrComponent.tsx');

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

  try {
    // =========================================================================
    // TEST 1 (Area 1): Persistent Disk D1 Emulation Across Close/Reopen + Config Check
    // =========================================================================
    const wranglerRaw = fs.readFileSync(path.resolve(process.cwd(), 'wrangler.jsonc'), 'utf-8');
    const wranglerCfg = JSON.parse(wranglerRaw);
    assert.strictEqual(wranglerCfg.d1_databases?.[0]?.binding, 'DB');
    assert.strictEqual(wranglerCfg.d1_databases?.[0]?.migrations_dir, 'migrations');

    // Read-only integrity check of existing server/data/security_framework.sqlite
    const prodPath = path.resolve(process.cwd(), 'server/data/security_framework.sqlite');
    assert.ok(fs.existsSync(prodPath), 'Production SQLite file must exist');
    const prodRo = new DatabaseSync(prodPath, { readOnly: true });
    try {
      const migs = prodRo.prepare('SELECT version FROM schema_migrations ORDER BY version ASC').all() as { version: string }[];
      assert.ok(migs.length >= 4, 'Production SQLite must have baseline migrations 0001-0004 applied');
      const usrCount = (prodRo.prepare('SELECT COUNT(*) as c FROM users').get() as any).c;
      assert.ok(Number(usrCount) >= 1, 'Production SQLite must have existing users intact');
    } finally {
      prodRo.close();
    }

    // Two-phase Worker persistent disk SQLite test
    const d1UserPwd = `D1PersistPwd_${Date.now()}!`;
    const workerEnvBase = {
      ENVIRONMENT: 'development',
      ZERO_TRUST_ORIGIN: 'https://serverless-securityverification.ai.studio',
      JWT_SECRET: 'worker_persist_test_jwt_secret_minimum_32_chars_2026'
    };
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };
    let phase1Codes: string[] = [];
    let persistedIncidentId = '';

    // Phase A: Write state via Worker D1 adapter -> close disk DB completely
    const dbPhaseA = new PersistentSecurityDatabase(tmpWorkerPersistDbPath);
    {
      const workerAdminPwd = `D1Admin_${Date.now()}!`;
      const { salt: aSalt, hash: aHash } = hashPassword(workerAdminPwd);
      dbPhaseA.prepare('UPDATE users SET password_salt = ?, password_hash = ?, mfa_enrolled = 1 WHERE username = ?')
        .bind(aSalt, aHash, 'secops_admin').run();

      const envA = { ...workerEnvBase, DB: createAsyncD1Adapter(dbPhaseA) };

      const regRes = await worker.fetch(new Request('http://localhost/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'd1_persist_user', password: d1UserPwd, role: 'Developer' })
      }), envA, ctx);
      assert.strictEqual(regRes.status, 200);

      // Directly approve test user in SQLite + enroll laptop recovery codes through Worker routes
      dbPhaseA.prepare("UPDATE users SET status = 'APPROVED', approved_by = 'secops_admin' WHERE username = 'd1_persist_user'").run();

      const l1: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'd1_persist_user', password: d1UserPwd })
      }), envA, ctx)).json();
      assert.strictEqual(l1.mfaRequired, true);
      assert.strictEqual(l1.enrollmentRequired, true);

      const en1: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/enroll-challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: l1.mfaChallengeId, mode: 'recovery_codes' })
      }), envA, ctx)).json();
      assert.strictEqual(en1.backupCodes?.length, 8);
      phase1Codes = en1.backupCodes;

      const ver1: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: l1.mfaChallengeId, code: phase1Codes[0], method: 'backup_code' })
      }), envA, ctx)).json();
      assert.strictEqual(ver1.success, true);
      assert.strictEqual(ver1.recoveryCodesRemaining, 7);

      // Create an incident under Developer/Admin via Worker
      // Promote temp user in Phase A DB ONLY inside isolated /tmp file for incident write test
      dbPhaseA.prepare("UPDATE users SET role = 'Admin' WHERE username = 'd1_persist_user'").run();
      const lAdmin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'd1_persist_user', password: d1UserPwd })
      }), envA, ctx)).json();
      const verAdmin: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: lAdmin.mfaChallengeId, code: phase1Codes[1], method: 'backup_code' })
      }), envA, ctx)).json();
      assert.strictEqual(verAdmin.recoveryCodesRemaining, 6);

      const incRes: any = await (await worker.fetch(new Request('http://localhost/api/incidents', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${verAdmin.token}` },
        body: JSON.stringify({ title: 'Persisted Across DB Restart', severity: 'HIGH', status: 'OPEN' })
      }), envA, ctx)).json();
      assert.ok(incRes.incident?.id);
      persistedIncidentId = incRes.incident.id;

      dbPhaseA.close();
    }

    // Phase B: Re-open disk SQLite file from scratch -> verify user enrollment, remaining codes (6), spent codes rejected, & incident persisted
    const dbPhaseB = new PersistentSecurityDatabase(tmpWorkerPersistDbPath);
    try {
      const envB = { ...workerEnvBase, DB: createAsyncD1Adapter(dbPhaseB) };
      const l2: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'd1_persist_user', password: d1UserPwd })
      }), envB, ctx)).json();
      assert.strictEqual(l2.enrollmentRequired, false, 'Enrollment state must persist on disk across DB close/reopen');
      assert.strictEqual(l2.recoveryCodesRemaining, 6, 'Remaining 6 recovery codes must persist across restart');

      // Reusing Phase A code #0 after restart must fail
      const replaySpent = await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: l2.mfaChallengeId, code: phase1Codes[0], method: 'backup_code' })
      }), envB, ctx);
      assert.strictEqual(replaySpent.status, 401, 'Spent recovery code must stay rejected after restart');

      // Using Phase A code #2 succeeds and leaves 5 codes
      const ver2: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: l2.mfaChallengeId, code: phase1Codes[2], method: 'backup_code' })
      }), envB, ctx)).json();
      assert.strictEqual(ver2.success, true);
      assert.strictEqual(ver2.recoveryCodesRemaining, 5);

      const incsB: any = await (await worker.fetch(new Request('http://localhost/api/incidents', {
        headers: { Authorization: `Bearer ${ver2.token}` }
      }), envB, ctx)).json();
      assert.ok((incsB.incidents || []).some((i: any) => i.id === persistedIncidentId), 'Incident written before restart must persist on disk');
    } finally {
      dbPhaseB.close();
    }
    console.log('✔ PASS 1: Local Worker D1 persistent disk storage verified across close/reopen + production SQLite schema 0001-0004 intact (Remote Cloudflare account deployment not run in offline sandbox)');

    // =========================================================================
    // TEST 2 (Area 3): Recovery Codes Concurrent Generation, Retry Safety & Single-Use Enforcement
    // =========================================================================
    const concUname = `ConcRecUser_${Date.now()}`;
    const concPwd = `StrongConc_${Date.now()}!`;
    userRepository.create({
      username: concUname,
      password: concPwd,
      role: 'Developer',
      base_risk_score: 10,
      status: 'APPROVED'
    });

    // 2A. Worker concurrent Promise.all enroll-challenge coalescing (same challenge)
    const workerDbConc = new PersistentSecurityDatabase(':memory:');
    try {
      const { salt, hash } = hashPassword(concPwd);
      workerDbConc.prepare(
        `INSERT INTO users (id, username, password_salt, password_hash, role, base_risk_score, status, mfa_enabled, mfa_enrolled)
         VALUES ('usr_conc_w', 'conc_w_user', ?, ?, 'Developer', 10, 'APPROVED', 1, 0)`
      ).bind(salt, hash).run();
      const envConc = { ...workerEnvBase, DB: createAsyncD1Adapter(workerDbConc) };

      const wLoginRes: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'conc_w_user', password: concPwd })
      }), envConc, ctx)).json();

      const [c1, c2, c3] = await Promise.all([
        worker.fetch(new Request('http://localhost/api/auth/mfa/enroll-challenge', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wLoginRes.mfaChallengeId, mode: 'recovery_codes' })
        }), envConc, ctx).then((r) => r.json() as Promise<any>),
        worker.fetch(new Request('http://localhost/api/auth/mfa/enroll-challenge', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wLoginRes.mfaChallengeId, mode: 'recovery_codes' })
        }), envConc, ctx).then((r) => r.json() as Promise<any>),
        worker.fetch(new Request('http://localhost/api/auth/mfa/enroll-challenge', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wLoginRes.mfaChallengeId, mode: 'recovery_codes' })
        }), envConc, ctx).then((r) => r.json() as Promise<any>)
      ]);

      assert.strictEqual(c1.success && c2.success && c3.success, true, 'All 3 concurrent enroll-challenge calls must succeed cleanly');
      assert.deepStrictEqual(c1.backupCodes, c2.backupCodes, 'Concurrent Worker enroll-challenge requests must coalesce to identical code set');
      assert.deepStrictEqual(c2.backupCodes, c3.backupCodes, 'Concurrent Worker enroll-challenge requests must match committed hashes');

      // Verify persisted hash count = 8 valid SHA-256 hashes
      const uRowW: any = workerDbConc.prepare('SELECT mfa_backup_codes FROM users WHERE id = ?').bind('usr_conc_w').first();
      const parsedHashesW = JSON.parse(uRowW.mfa_backup_codes);
      assert.strictEqual(parsedHashesW.length, 8);
      assert.ok(parsedHashesW.every((h: string) => /^[0-9a-f]{64}$/.test(h)));

      // Retry BEFORE verification (simulating dropped response / Generate Fresh Set) succeeds with fresh codes and still verifies cleanly
      const retryBeforeVerify: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/enroll-challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: wLoginRes.mfaChallengeId, mode: 'recovery_codes' })
      }), envConc, ctx)).json();
      assert.strictEqual(retryBeforeVerify.success, true);
      assert.strictEqual(retryBeforeVerify.backupCodes.length, 8);

      // Confirm code #0 from retried set activates MFA and leaves 7
      const activateW: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: wLoginRes.mfaChallengeId, code: retryBeforeVerify.backupCodes[0], method: 'backup_code' })
      }), envConc, ctx)).json();
      assert.strictEqual(activateW.success, true);
      assert.strictEqual(activateW.recoveryCodesRemaining, 7);

      // Retry AFTER activation (on subsequent login challenge) must return 403 and preserve the 7 codes
      const wLogin2: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'conc_w_user', password: concPwd })
      }), envConc, ctx)).json();
      const blockedAfterEnroll = await worker.fetch(new Request('http://localhost/api/auth/mfa/enroll-challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: wLogin2.mfaChallengeId, mode: 'recovery_codes' })
      }), envConc, ctx);
      assert.strictEqual(blockedAfterEnroll.status, 403, 'Post-activation retry of enroll-challenge must return 403');
      const uRowAfter: any = workerDbConc.prepare('SELECT mfa_backup_codes FROM users WHERE id = ?').bind('usr_conc_w').first();
      assert.strictEqual(JSON.parse(uRowAfter.mfa_backup_codes).length, 7, '403 retry must not overwrite remaining 7 codes');
    } finally {
      workerDbConc.close();
    }

    // 2B. Live Express HTTP concurrent generation + retry safety + single-use enforcement
    const eLogin1: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: concUname, password: concPwd })
    })).json();
    assert.strictEqual(eLogin1.mfaRequired, true);

    const [eGen1, eGen2, eGen3] = await Promise.all([
      originalFetch(`${baseUrl}/api/auth/mfa/enroll-challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: eLogin1.mfaChallengeId, mode: 'recovery_codes' })
      }).then((r) => r.json() as Promise<any>),
      originalFetch(`${baseUrl}/api/auth/mfa/enroll-challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: eLogin1.mfaChallengeId, mode: 'recovery_codes' })
      }).then((r) => r.json() as Promise<any>),
      originalFetch(`${baseUrl}/api/auth/mfa/enroll-challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: eLogin1.mfaChallengeId, mode: 'recovery_codes' })
      }).then((r) => r.json() as Promise<any>)
    ]);
    assert.ok(eGen1.success && eGen2.success && eGen3.success);
    assert.strictEqual(userRepository.findByUsername(concUname)!.mfa_backup_codes!.length, 8);

    // Retry safely before verification -> last generated set verifies cleanly & activates mfa_enrolled
    const eRetry: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/enroll-challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: eLogin1.mfaChallengeId, mode: 'recovery_codes' })
    })).json();
    assert.strictEqual(eRetry.success, true);

    const eVer0: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: eLogin1.mfaChallengeId, code: eRetry.backupCodes[0], method: 'backup_code' })
    })).json();
    assert.strictEqual(eVer0.success, true);
    assert.strictEqual(eVer0.recoveryCodesRemaining, 7);

    // Concurrent single-use race over live Express HTTP -> strictly 1 succeeds, 1 fails
    const [eL2a, eL2b] = await Promise.all([
      originalFetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: concUname, password: concPwd })
      }).then((r) => r.json() as Promise<any>),
      originalFetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: concUname, password: concPwd })
      }).then((r) => r.json() as Promise<any>)
    ]);
    const [raceV1, raceV2] = await Promise.all([
      originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: eL2a.mfaChallengeId, code: eRetry.backupCodes[1], method: 'backup_code' })
      }),
      originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: eL2b.mfaChallengeId, code: eRetry.backupCodes[1], method: 'backup_code' })
      })
    ]);
    assert.strictEqual([raceV1, raceV2].filter((r) => r.status === 200).length, 1, 'Strictly 1 concurrent recovery verification may succeed over HTTP');
    assert.strictEqual(userRepository.findByUsername(concUname)!.mfa_backup_codes!.length, 6);
    console.log('✔ PASS 2: Recovery codes concurrent generation, pre/post-enrollment retry safety & single-use CAS verified on Worker & Express');

    // =========================================================================
    // TEST 3 (Area 4): MfaVerificationCard UI Spinner Fix, AbortController StrictMode & Tab Switching
    // =========================================================================
    // Bridge relative /api/* fetch calls inside React components to live Express server
    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' && input.startsWith('/') ? `${baseUrl}${input}` : input;
      return originalFetch(url, init);
    }) as any;

    const uiUname = `UiMfaTester_${Date.now()}`;
    const uiPwd = `StrongUiPwd_${Date.now()}!`;
    const uiEmail = `uimfa_${Date.now()}@example.com`;
    userRepository.create({
      username: uiUname,
      password: uiPwd,
      role: 'Developer',
      base_risk_score: 12,
      status: 'APPROVED'
    });
    const uiCreated = userRepository.findByUsername(uiUname)!;
    // Mark user's individual email as verified & admin-approved so Email MFA option is active for this user only
    db.prepare(
      'UPDATE users SET auth_email = ?, auth_email_verified = 1, auth_email_approved = 1 WHERE id = ?'
    )
      .bind(uiEmail, uiCreated.id)
      .run();

    const uiLoginJson: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: uiUname, password: uiPwd })
    })).json();
    assert.strictEqual(uiLoginJson.emailMfaAvailable, true, 'User with verified + approved email must have emailMfaAvailable');

    const mountContainer = doc.createElement('div');
    doc.body.appendChild(mountContainer);
    let verifiedSessionFromUi: any = null;

    const challengeObj = {
      mfaSessionId: uiLoginJson.mfaChallengeId,
      username: uiUname,
      user: uiLoginJson.user,
      emailMasked: uiLoginJson.emailMasked,
      emailMfaAvailable: uiLoginJson.emailMfaAvailable,
      emailMfaUnavailableReason: uiLoginJson.emailMfaUnavailableReason,
      totpAvailable: uiLoginJson.totpAvailable,
      totpEnrolled: uiLoginJson.totpEnrolled,
      methods: uiLoginJson.methods,
      preferredMethod: uiLoginJson.preferredMethod,
      enrollmentRequired: Boolean(uiLoginJson.enrollmentRequired),
      attemptsLeft: 5,
      expiresInSeconds: 300
    };

    // 3A. StrictMode mount/unmount/remount renders Email Verification + mandatory OK confirmation button without leaking secrets/OTPs
    const strictRoot = createRoot(mountContainer as any);
    await React.act(async () => {
      strictRoot.render(
        React.createElement(
          React.StrictMode,
          null,
          React.createElement(
            ThemeProvider,
            null,
            React.createElement(MfaVerificationCard, {
              challenge: challengeObj,
              onVerifySuccess: (s: any) => { verifiedSessionFromUi = s; },
              onCancel: () => {}
            })
          )
        )
      );
    });
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 80));
    });

    const renderedTextAfterLoad = mountContainer.textContent;
    assert.ok(!renderedTextAfterLoad.includes('saidineshreddyp255@gmail.com'), 'Admin designated email must NEVER appear as destination for ordinary user');
    assert.ok(renderedTextAfterLoad.includes('OK — Confirm & Send Code'), 'Mandatory OK confirmation button must render for Email Verification');

    // 3B. Tab switching between Authenticator App & Recovery Code never exposes TOTP secrets or recovery codes
    const authTabBtn = mountContainer.querySelectorAll('button').find((b) => b.textContent.includes('Authenticator App'));
    assert.ok(authTabBtn, 'Authenticator App tab button must exist');
    await React.act(async () => {
      authTabBtn!.click();
      await new Promise((r) => setTimeout(r, 40));
    });
    assert.ok(
      mountContainer.textContent.includes('Enter 6-Digit Authenticator Code'),
      'Authenticator code entry tab must render'
    );
    assert.ok(!mountContainer.textContent.includes('Manual Setup Key'), 'Raw Base32 manual setup key must NOT be exposed in DOM');

    const emailTabBtn = mountContainer.querySelectorAll('button').find((b) => b.textContent.includes('Email Verification'));
    assert.ok(emailTabBtn, 'Email Verification tab button must exist');
    await React.act(async () => {
      emailTabBtn!.click();
    });

    // 3C. Authorize transient Gmail OAuth token in JS memory, intercept upstream Gmail messages/send MIME email on backend, click OK — Confirm & Send Code, and verify OTP
    const gmailMod = await import('../src/utils/gmailMfaDelivery.ts');
    let sentMimeDecoded = '';
    let sentToGmailEndpoint = false;
    (globalThis as any).fetch = (input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
        sentToGmailEndpoint = true;
        const parsedBody = JSON.parse(init?.body || '{}');
        const b64 = String(parsedBody.raw || '').replace(/-/g, '+').replace(/_/g, '/');
        sentMimeDecoded = Buffer.from(b64, 'base64').toString('utf8');
        return Promise.resolve(
          new Response(JSON.stringify({ id: 'gmail_msg_ui_001', threadId: 'thr_ui_001' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' }
          })
        );
      }
      const target = url.startsWith('http') ? url : `${baseUrl}${url}`;
      return originalFetch(target, init);
    };

    await React.act(async () => {
      gmailMod.setGmailAccessTokenInMemory('ya29.test-ui-gmail-token', 'sender@example.com');
      await new Promise((r) => setTimeout(r, 30));
    });
    assert.ok(!String((globalThis as any).localStorage?.getItem?.('gmail_token') || ''), 'OAuth token must stay in memory only');

    const okConfirmSendBtn = mountContainer.querySelectorAll('button').find((b) =>
      b.textContent.includes('OK — Confirm & Send Code')
    );
    assert.ok(okConfirmSendBtn, 'Mandatory OK — Confirm & Send Code button must exist');
    await React.act(async () => {
      okConfirmSendBtn!.click();
      await new Promise((r) => setTimeout(r, 120));
    });

    assert.ok(sentToGmailEndpoint, 'Clicking OK — Confirm & Send Code must trigger server-side Gmail dispatch');
    assert.ok(sentMimeDecoded.includes(`To: ${uiEmail}`), 'Email OTP must go ONLY to user approved email');
    assert.ok(!sentMimeDecoded.includes('saidineshreddyp255@gmail.com'), 'Admin email must NOT receive ordinary user OTP');
    const otpMatch = sentMimeDecoded.match(/Login Verification Code \(Single-Use\):\s*(\d{6})/);
    assert.ok(otpMatch && otpMatch[1], 'Dispatched MIME email must contain 6-digit single-use Email OTP');
    assert.ok(!mountContainer.textContent.includes(otpMatch[1]), 'Plaintext OTP must NEVER appear in frontend DOM');
    assert.ok(mountContainer.textContent.includes('gmail_msg_ui_001'), 'Sent banner must display delivery reference ID');

    // Fill the 6-digit inputs and submit email_otp verification
    const digitInputs = Array.from(mountContainer.querySelectorAll('input'));
    assert.strictEqual(digitInputs.length, 6, '6 single-digit Email OTP inputs must render');
    const nativeSetter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(digitInputs[0]), 'value')?.set;
    await React.act(async () => {
      otpMatch[1].split('').forEach((d, idx) => {
        nativeSetter?.call(digitInputs[idx], d);
        digitInputs[idx].dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
        digitInputs[idx].dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
      });
    });

    const submitBtn = mountContainer.querySelectorAll('button').find((b) => b.textContent.includes('Verify & Authorize Zero-Trust Session'));
    assert.ok(submitBtn);
    await React.act(async () => {
      submitBtn!.click();
      await new Promise((r) => setTimeout(r, 100));
    });
    assert.ok(verifiedSessionFromUi?.token && verifiedSessionFromUi.mfaMethod === 'email_otp', 'Submitting emailed OTP verifies MFA and completes login');
    gmailMod.clearGmailAccessToken();

    await React.act(async () => {
      strictRoot.unmount();
    });
    doc.body.removeChild(mountContainer);
    console.log('✔ PASS 3: MfaVerificationCard conceals OTPs/secrets, enforces OK confirmation button, dispatches OTP only to user approved email, and verifies login');

    // =========================================================================
    // TEST 4 (Area 4): AuthModal Real-Time Approval Polling -> Automatic MFA Transition
    // =========================================================================
    const pollUname = `PollUser_${Date.now()}`;
    const pollPwd = `StrongPoll_${Date.now()}!`;
    policyRepository.updatePolicy({ requireAdminApprovalForNewLogins: true });

    const authContainer = doc.createElement('div');
    doc.body.appendChild(authContainer);
    const authRoot = createRoot(authContainer as any);
    await React.act(async () => {
      authRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AuthModal, {
            isOpen: true,
            onClose: () => {},
            users: [],
            currentSession: null,
            onLoginSuccess: () => {},
            onLogout: () => {}
          })
        )
      );
    });

    // Register pending user directly via API & attempt login via AuthModal Sign In form so pendingApprovalUser & pendingPasswordRef trigger polling
    const pollRegRes = await originalFetch(`${baseUrl}/api/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: pollUname, password: pollPwd, role: 'Developer', department: 'Cloud QA' })
    });
    assert.strictEqual(pollRegRes.status, 200, 'Poll test user registration must succeed');

    const loginInputs = authContainer.querySelectorAll('input');
    assert.ok(loginInputs.length >= 2, 'AuthModal login inputs must render');
    const nativeInputValueSetter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(loginInputs[0]), 'value')?.set;
    await React.act(async () => {
      nativeInputValueSetter?.call(loginInputs[0], pollUname);
      loginInputs[0].dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      loginInputs[0].dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
      nativeInputValueSetter?.call(loginInputs[1], pollPwd);
      loginInputs[1].dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      loginInputs[1].dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
    });
    assert.strictEqual(loginInputs[0].value, pollUname, 'Controlled username input must reflect updated value');

    const loginForm = authContainer.querySelector('form');
    assert.ok(loginForm);
    await React.act(async () => {
      loginForm!.dispatchEvent(new (globalThis as any).Event('submit', { bubbles: true, cancelable: true }));
      await new Promise((r) => setTimeout(r, 150));
    });
    assert.ok(authContainer.textContent.includes('PENDING_APPROVAL'), `AuthModal must transition into PENDING_APPROVAL waiting screen; got: ${authContainer.textContent.slice(0, 300)}`);

    // Approve user via live Admin HTTP endpoint & wait for the real 2.5s poll loop to detect clearance and transition into MFA
    const adminUser = userRepository.findByUsername('secops_admin')!;
    const adminToken = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: 'Admin',
      jti: `jti_poll_admin_${crypto.randomBytes(4).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: adminUser.id,
      username: adminUser.username,
      role: 'Admin',
      token: adminToken,
      expiresInSeconds: 3600,
      ipAddress: '127.0.0.1'
    });
    const approveHttpRes = await originalFetch(`${baseUrl}/api/system/users/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ username: pollUname })
    });
    assert.strictEqual(approveHttpRes.status, 200, 'Live HTTP Admin approval must succeed');

    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 2750));
    });

    assert.ok(
      authContainer.textContent.includes('Multi-Factor Authentication') &&
      authContainer.textContent.includes('Single-Use Recovery Code Verification'),
      'Real-time approval polling must automatically transition AuthModal straight into Factor 2 MFA verification'
    );
    await React.act(async () => {
      authRoot.unmount();
    });
    doc.body.removeChild(authContainer);
    console.log('✔ PASS 4: AuthModal real-time approval polling transitions cleanly from PENDING_APPROVAL into Factor-2 MFA');

    // =========================================================================
    // TEST 5 (Area 4): Live Express SSE Stream + Reconnect AND useRealtimeMonitor Hook Reconnection
    // =========================================================================
    // 5A: Real HTTP SSE stream connect -> receive initial CONNECTED -> trigger event -> receive NEW_INVOCATION -> disconnect -> reconnect
    async function readSseUntil(
      url: string,
      predicate: (events: any[]) => boolean,
      onConnected?: () => Promise<void>
    ): Promise<any[]> {
      const controller = new AbortController();
      const res = await originalFetch(url, { signal: controller.signal });
      assert.strictEqual(res.status, 200);
      const reader = res.body!.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      const parsedEvents: any[] = [];
      let notifiedConnect = false;

      const deadline = Date.now() + 3000;
      while (Date.now() < deadline) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const frames = buf.split('\n\n');
        buf = frames.pop() || '';
        for (const frame of frames) {
          const line = frame.split('\n').find((l) => l.startsWith('data:'));
          if (line) {
            const ev = JSON.parse(line.slice(5).trim());
            parsedEvents.push(ev);
            if (!notifiedConnect && ev.type === 'CONNECTED' && onConnected) {
              notifiedConnect = true;
              await onConnected();
            }
          }
        }
        if (predicate(parsedEvents)) {
          controller.abort();
          return parsedEvents;
        }
      }
      controller.abort();
      return parsedEvents;
    }

    const sseSession1 = await readSseUntil(
      `${baseUrl}/api/v1/realtime/stream`,
      (evs) => evs.some((e) => e.type === 'CONNECTED') && evs.some((e) => e.type === 'NEW_INVOCATION' && e.data?.requested_function === '/api/sse_probe_1'),
      async () => {
        auditRepository.record({
          username: 'sse_tester',
          requested_function: '/api/sse_probe_1',
          calculated_risk: 10,
          status: 'ALLOWED',
          reason: 'SSE live stream check #1',
          verification_latency_ms: 0.4,
          event_type: 'STANDARD_VERIFICATION'
        });
      }
    );
    assert.ok(sseSession1.some((e) => e.type === 'CONNECTED'));
    assert.ok(sseSession1.some((e) => e.data?.requested_function === '/api/sse_probe_1'));

    // Reconnect fresh SSE client after disconnect and verify live push continues working cleanly
    const sseSession2 = await readSseUntil(
      `${baseUrl}/api/v1/realtime/stream`,
      (evs) => evs.some((e) => e.type === 'CONNECTED') && evs.some((e) => e.type === 'NEW_INVOCATION' && e.data?.requested_function === '/api/sse_probe_2'),
      async () => {
        auditRepository.record({
          username: 'sse_tester',
          requested_function: '/api/sse_probe_2',
          calculated_risk: 12,
          status: 'ALLOWED',
          reason: 'SSE reconnect live check #2',
          verification_latency_ms: 0.4,
          event_type: 'STANDARD_VERIFICATION'
        });
      }
    );
    assert.ok(sseSession2.some((e) => e.data?.requested_function === '/api/sse_probe_2'), 'Reconnected SSE stream must receive subsequent live events');

    // 5B: useRealtimeMonitor Hook State Transitions (LIVE_STREAMING -> error -> POLLING_FALLBACK -> RECONNECTING -> LIVE_STREAMING)
    const createdEventSources: any[] = [];
    class FakeEventSource {
      url: string;
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: string }) => void) | null = null;
      onerror: ((err?: any) => void) | null = null;
      closed = false;
      constructor(url: string) {
        this.url = url;
        createdEventSources.push(this);
      }
      close() {
        this.closed = true;
      }
    }
    (globalThis as any).EventSource = FakeEventSource;

    const hookContainer = doc.createElement('div');
    doc.body.appendChild(hookContainer);
    let latestState: any = null;
    const receivedLogs: any[] = [];

    const HookProbe = () => {
      const state = useRealtimeMonitor({
        pollingIntervalMs: 120,
        onNewLog: (l) => receivedLogs.push(l)
      });
      latestState = state;
      return React.createElement('span', null, `${state.connectionStatus}:${state.reconnectAttempts}:${state.streamEventsCount}`);
    };

    const hookRoot = createRoot(hookContainer as any);
    await React.act(async () => {
      hookRoot.render(React.createElement(HookProbe));
    });
    assert.strictEqual(createdEventSources.length, 1);

    await React.act(async () => {
      createdEventSources[0].onopen?.();
    });
    assert.strictEqual(latestState.connectionStatus, 'LIVE_STREAMING');
    assert.strictEqual(latestState.reconnectAttempts, 0);

    // Send duplicate event -> deduplicated
    const dupEv = JSON.stringify({
      type: 'NEW_INVOCATION',
      timestamp: '2026-11-22T10:00:00Z',
      data: { id: 901, timestamp: '2026-11-22T10:00:00Z', requested_function: '/api/probe' }
    });
    await React.act(async () => {
      createdEventSources[0].onmessage?.({ data: dupEv });
      createdEventSources[0].onmessage?.({ data: dupEv });
    });
    assert.strictEqual(receivedLogs.length, 1, 'Duplicate SSE event must be deduplicated');

    // Trigger SSE error -> immediate transition to POLLING_FALLBACK & reconnectAttempts = 1
    await React.act(async () => {
      createdEventSources[0].onerror?.(new Error('dropped'));
    });
    assert.strictEqual(createdEventSources[0].closed, true);
    assert.strictEqual(latestState.connectionStatus, 'POLLING_FALLBACK');
    assert.strictEqual(latestState.reconnectAttempts, 1);

    // Wait past initial 3000ms backoff timer -> RECONNECTING -> spawns 2nd EventSource -> open resets status to LIVE_STREAMING
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 3150));
    });
    assert.strictEqual(createdEventSources.length, 2, 'Reconnect backoff must instantiate a new EventSource');
    await React.act(async () => {
      createdEventSources[1].onopen?.();
    });
    assert.strictEqual(latestState.connectionStatus, 'LIVE_STREAMING');
    assert.strictEqual(latestState.reconnectAttempts, 0);
    assert.strictEqual(latestState.isLive, true);

    await React.act(async () => {
      hookRoot.unmount();
    });
    doc.body.removeChild(hookContainer);

    // 5C: Section F SSE Edge Reliability (burst onerror, Retry Now, offline/online, deadline-based visibility sync, unmount safety)
    createdEventSources.length = 0;
    const edgeContainer = doc.createElement('div');
    doc.body.appendChild(edgeContainer);
    let edgeState: any = null;
    let edgeRenderCount = 0;

    const EdgeHookProbe = () => {
      edgeRenderCount += 1;
      const state = useRealtimeMonitor({
        pollingIntervalMs: 10000,
        initialReconnectDelayMs: 6000,
        jitterRatio: 0
      });
      edgeState = state;
      return React.createElement(
        'span',
        null,
        `${state.connectionStatus}:${state.uiConnectionStatus}:${state.reconnectionIn ?? 'none'}`
      );
    };

    const edgeRoot = createRoot(edgeContainer as any);
    await React.act(async () => {
      edgeRoot.render(React.createElement(EdgeHookProbe));
    });
    await React.act(async () => {
      createdEventSources[0].onopen?.();
    });
    assert.strictEqual(edgeState.connectionStatus, 'LIVE_STREAMING');
    assert.strictEqual(edgeState.uiConnectionStatus, 'connected');
    assert.strictEqual(edgeState.reconnectionIn, null);

    // Repeated onerror burst must coalesce to a single backoff timer and reconnectAttempts = 1
    await React.act(async () => {
      createdEventSources[0].onerror?.(new Error('drop1'));
      createdEventSources[0].onerror?.(new Error('drop2'));
    });
    assert.strictEqual(edgeState.connectionStatus, 'POLLING_FALLBACK');
    assert.strictEqual(edgeState.uiConnectionStatus, 'syncing');
    assert.strictEqual(edgeState.reconnectAttempts, 1);
    assert.strictEqual(edgeState.reconnectionIn, 6);
    assert.ok(typeof edgeState.retryDeadlineAt === 'number' && edgeState.retryDeadlineAt > Date.now());
    assert.strictEqual(createdEventSources.length, 1);

    // Manual Retry Now cancels active 6s backoff immediately
    await React.act(async () => {
      edgeState.reconnectNow();
    });
    assert.strictEqual(createdEventSources.length, 2, 'Manual Retry Now must immediately open new EventSource');
    assert.strictEqual(edgeState.reconnectionIn, null);
    assert.strictEqual(edgeState.reconnectAttempts, 0);
    await React.act(async () => {
      createdEventSources[1].onopen?.();
    });
    assert.strictEqual(edgeState.connectionStatus, 'LIVE_STREAMING');

    // Browser offline -> online transition (attach real listener map on globalThis window shim)
    const origWinAdd = (globalThis as any).addEventListener;
    const origWinRemove = (globalThis as any).removeEventListener;
    const origWinDispatch = (globalThis as any).dispatchEvent;
    const winListeners = new Map<string, Set<Function>>();
    (globalThis as any).addEventListener = (type: string, fn: Function) => {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type)!.add(fn);
    };
    (globalThis as any).removeEventListener = (type: string, fn: Function) => {
      winListeners.get(type)?.delete(fn);
    };
    (globalThis as any).dispatchEvent = (ev: any) => {
      for (const fn of winListeners.get(ev?.type) || []) {
        fn(ev);
      }
      return true;
    };

    try {
      // Re-mount EdgeHookProbe under active window event listener map so offline/online listeners register
      await React.act(async () => {
        edgeRoot.render(React.createElement(EdgeHookProbe));
      });
      await React.act(async () => {
        edgeRoot.unmount();
      });
      const edgeRoot2 = createRoot(edgeContainer as any);
      createdEventSources.length = 0;
      await React.act(async () => {
        edgeRoot2.render(React.createElement(EdgeHookProbe));
      });
      await React.act(async () => {
        createdEventSources[0].onopen?.();
      });

      await React.act(async () => {
        (globalThis as any).dispatchEvent({ type: 'offline' });
      });
      assert.strictEqual(edgeState.isOnline, false);
      assert.strictEqual(edgeState.connectionStatus, 'POLLING_FALLBACK');
      assert.strictEqual(createdEventSources[0].closed, true);
      assert.strictEqual(edgeState.reconnectionIn, null);

      await React.act(async () => {
        (globalThis as any).dispatchEvent({ type: 'online' });
      });
      assert.strictEqual(edgeState.isOnline, true);
      assert.strictEqual(createdEventSources.length, 2, 'Coming back online must trigger immediate reconnect');
      await React.act(async () => {
        createdEventSources[1].onopen?.();
      });
      assert.strictEqual(edgeState.connectionStatus, 'LIVE_STREAMING');

      // Deadline-derived countdown + tab foreground recovery when throttled past deadline
      const realDateNow = Date.now;
      let fakeNow = realDateNow();
      Date.now = () => fakeNow;
      try {
        await React.act(async () => {
          createdEventSources[1].onerror?.(new Error('drop-before-sleep'));
        });
        assert.strictEqual(edgeState.reconnectionIn, 6);

        // Simulate browser sleep 3.5s (without relying on accumulated ticks) -> visibilitychange updates from deadline
        fakeNow += 3500;
        Object.defineProperty(doc, 'visibilityState', { configurable: true, get: () => 'visible' });
        await React.act(async () => {
          doc.dispatchEvent(new (globalThis as any).Event('visibilitychange'));
        });
        assert.strictEqual(edgeState.reconnectionIn, 3, 'Countdown must reflect remaining deadline (2.5s -> 3s)');

        // Simulate sleep past full deadline -> foreground visibilitychange triggers immediate reconnect
        fakeNow += 3000;
        await React.act(async () => {
          doc.dispatchEvent(new (globalThis as any).Event('visibilitychange'));
        });
        assert.strictEqual(createdEventSources.length, 3, 'Expired deadline on foreground return must reconnect immediately');
      } finally {
        Date.now = realDateNow;
      }

      // Component unmount during active backoff -> zero post-unmount state updates or leaked timers
      await React.act(async () => {
        createdEventSources[2].onerror?.(new Error('drop-before-unmount'));
      });
      assert.strictEqual(edgeState.reconnectAttempts, 2);
      assert.strictEqual(edgeState.reconnectionIn, 12);
      const rendersAtUnmount = edgeRenderCount;
      const sourcesAtUnmount = createdEventSources.length;
      await React.act(async () => {
        edgeRoot2.unmount();
      });
      await React.act(async () => {
        await new Promise((r) => setTimeout(r, 350));
      });
      assert.strictEqual(edgeRenderCount, rendersAtUnmount, 'Unmounted hook must trigger zero post-unmount state updates');
      assert.strictEqual(createdEventSources.length, sourcesAtUnmount, 'Unmounted hook must not spawn new EventSources');
    } finally {
      (globalThis as any).addEventListener = origWinAdd;
      (globalThis as any).removeEventListener = origWinRemove;
      (globalThis as any).dispatchEvent = origWinDispatch;
    }
    doc.body.removeChild(edgeContainer);

    console.log('✔ PASS 5: Live Express SSE stream reconnect & useRealtimeMonitor fallback/backoff/edge lifecycle verified');

    // =========================================================================
    // TEST 6: ThreatHeatmap Intensity Coordinate Mapping, React 19 UI & SHA-256 Chain Check
    // =========================================================================
    const sampleHeatmapLogs = [
      {
        id: 1,
        timestamp: '2026-11-23T10:00:00.000Z',
        username: 'threat_actor',
        requested_function: '/api/deployWorkerCode',
        calculated_risk: 95,
        status: 'BLOCKED' as const,
        reason: 'Link-Local IMDS Probe (169.254.169.254)',
        verification_latency_ms: 0.42,
        event_type: 'CLOUD_METADATA_SSRF'
      },
      {
        id: 2,
        timestamp: '2026-11-23T10:01:00.000Z',
        username: 'threat_actor',
        requested_function: '/api/deployWorkerCode',
        calculated_risk: 90,
        status: 'BLOCKED' as const,
        reason: 'Markov sequence deviation: abnormal invocation order',
        verification_latency_ms: 0.38,
        event_type: 'SEQUENCE_VIOLATION'
      },
      {
        id: 3,
        timestamp: '2026-11-23T10:02:00.000Z',
        username: 'cloud_dev',
        requested_function: '/api/getDashboardMetrics',
        calculated_risk: 15,
        status: 'ALLOWED' as const,
        reason: 'Passed 15-step verification',
        verification_latency_ms: 0.31,
        event_type: 'STANDARD_VERIFICATION'
      }
    ];

    const vectorModel = buildHeatmapModel({
      logs: sampleHeatmapLogs,
      axisMode: 'vector',
      intensityBasis: 'composite',
      trafficFilter: 'ALL',
      functionQuery: '',
      maxThreshold: 75
    });
    assert.strictEqual(vectorModel.rows[0].functionName, 'deployWorkerCode', 'Most frequently attacked function must rank first');
    assert.strictEqual(vectorModel.rows[0].blockedHits, 2);
    assert.ok(vectorModel.hottestCell && vectorModel.hottestCell.functionName === 'deployWorkerCode');
    assert.strictEqual(vectorModel.hottestCell.severityLabel, 'Critical');

    // Mount real ThreatHeatmap React 19 tree + verify interactive axis toggle, cell selection & live /api/v1/audit/verify-chain
    const adminForChain = userRepository.findByUsername('secops_admin')!;
    const chainToken = signJwt({
      sub: adminForChain.id,
      username: adminForChain.username,
      role: 'Admin',
      jti: `jti_chain_${crypto.randomBytes(4).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: adminForChain.id,
      username: adminForChain.username,
      role: 'Admin',
      token: chainToken,
      expiresInSeconds: 3600
    });
    const { setActiveAuthToken } = await import('../src/utils/authTokenStore.ts');
    setActiveAuthToken(chainToken);

    const heatmapContainer = doc.createElement('div');
    doc.body.appendChild(heatmapContainer);
    const heatmapRoot = createRoot(heatmapContainer as any);
    await React.act(async () => {
      heatmapRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(ThreatHeatmap, {
            logs: sampleHeatmapLogs,
            maxThreshold: 75,
            realtimeTelemetry: {
              connectionStatus: 'LIVE_STREAMING',
              lastServerTime: new Date().toISOString(),
              streamEventsCount: 12,
              reconnectAttempts: 0,
              isLive: true
            }
          })
        )
      );
    });
    assert.ok(heatmapContainer.textContent.includes('Threat Coordinate Heatmap'));
    assert.ok(heatmapContainer.textContent.includes('deployWorkerCode'));
    assert.ok(heatmapContainer.textContent.includes('SSE Stream Live (12)'));

    // Switch to Vector x Function mode and click Verify SHA-256 Chain
    const vectorBtn = heatmapContainer.querySelectorAll('button').find((b: any) => b.getAttribute('id') === 'btn-heatmap-axis-vector');
    assert.ok(vectorBtn, 'Vector x Function button must render');
    await React.act(async () => {
      vectorBtn!.click();
    });
    assert.ok(heatmapContainer.textContent.includes('Cloud SSRF'), 'Vector axis header must appear after mode switch');

    const verifyChainBtn = heatmapContainer.querySelectorAll('button').find((b: any) => b.getAttribute('id') === 'btn-verify-audit-chain');
    assert.ok(verifyChainBtn, 'Verify SHA-256 Chain button must render');
    await React.act(async () => {
      verifyChainBtn!.click();
      await new Promise((r) => setTimeout(r, 120));
    });
    assert.ok(
      heatmapContainer.textContent.includes('SHA-256 Chain Verified Intact'),
      `Live /api/v1/audit/verify-chain must report intact SHA-256 chain; got: ${heatmapContainer.textContent.slice(0, 350)}`
    );

    setActiveAuthToken(null);
    await React.act(async () => {
      heatmapRoot.unmount();
    });
    doc.body.removeChild(heatmapContainer);
    console.log('✔ PASS 6: ThreatHeatmap coordinate mapping, React 19 vector/temporal UI & live SHA-256 chain check verified');

    // =========================================================================
    // TEST 7: UserDatabaseModal Optional Authentication Email + Standalone EmailMfaVerification
    // =========================================================================
    const addedPayloads: any[] = [];
    const udbContainer = doc.createElement('div');
    doc.body.appendChild(udbContainer);
    const udbRoot = createRoot(udbContainer as any);

    await React.act(async () => {
      udbRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(UserDatabaseModal, {
            isOpen: true,
            onClose: () => {},
            users: [],
            onAddUser: async (u: any) => {
              addedPayloads.push(u);
              return {
                success: true,
                emailAssociation: {
                  requested: Boolean(u.authEmail),
                  normalizedEmail: u.authEmail || null,
                  verificationEmailSent: Boolean(u.authEmail),
                  requiresAdminApproval: Boolean(u.authEmail)
                }
              };
            },
            onDeleteUser: () => {},
            onToggleRole: () => {},
            onUpdateBaseRisk: () => {}
          })
        )
      );
    });

    const openProvisionBtn = udbContainer.querySelectorAll('button').find((b: any) => b.textContent.includes('Save New User Login'));
    assert.ok(openProvisionBtn, 'Save New User Login button must render');
    await React.act(async () => {
      openProvisionBtn!.click();
    });

    assert.ok(udbContainer.textContent.includes('Authentication Email (Optional)'), 'UserDatabaseModal must render Authentication Email (Optional)');
    const udbInputs = udbContainer.querySelectorAll('input');
    const unameInput = udbInputs.find((inp: any) => String(inp.getAttribute('placeholder') || '').includes('devops_elena'))!;
    const pwdInput = udbInputs.find((inp: any) => String(inp.getAttribute('placeholder') || '').includes('Create user password'))!;
    const authEmailInput = udbInputs.find((inp: any) => String(inp.getAttribute('placeholder') || '').includes('user@domain.com'))!;
    assert.ok(unameInput && pwdInput && authEmailInput, 'Username, Password, and Authentication Email inputs must render');
    const udbSetter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(unameInput), 'value')?.set;

    // Invalid email blocks submission cleanly
    await React.act(async () => {
      udbSetter?.call(unameInput, 'ui_provision_user');
      unameInput.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      unameInput.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
      udbSetter?.call(authEmailInput, 'not-an-email');
      authEmailInput.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      authEmailInput.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
      udbSetter?.call(pwdInput, 'StrongProvision!2026');
      pwdInput.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      pwdInput.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
    });
    const udbForm = udbContainer.querySelector('form');
    assert.ok(udbForm);
    await React.act(async () => {
      udbForm!.dispatchEvent(new (globalThis as any).Event('submit', { bubbles: true, cancelable: true }));
    });
    assert.strictEqual(addedPayloads.length, 0, 'Invalid email must be blocked client-side');

    // Valid mixed-case email normalizes to lowercase and shows pending feedback notice
    await React.act(async () => {
      udbSetter?.call(authEmailInput, '  Mixed.Case.User@SecOps-Client.IO ');
      authEmailInput.dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
      authEmailInput.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
    });
    await React.act(async () => {
      udbForm!.dispatchEvent(new (globalThis as any).Event('submit', { bubbles: true, cancelable: true }));
      await new Promise((r) => setTimeout(r, 40));
    });
    assert.strictEqual(addedPayloads.length, 1);
    assert.strictEqual(addedPayloads[0].authEmail, 'mixed.case.user@secops-client.io', 'authEmail must normalize to lowercase');
    assert.ok(udbContainer.textContent.includes('Ownership verification and Administrator email approval are required'));

    await React.act(async () => {
      udbRoot.unmount();
    });
    doc.body.removeChild(udbContainer);

    // 7B: Standalone EmailMfaVerification double-click protection, Resend SENT status, countdown & 6-digit input
    let emailSendCalls = 0;
    const prevGlobalFetch = globalThis.fetch;
    (globalThis as any).fetch = async (input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url.endsWith('/api/auth/email/provider-status')) {
        return new Response(JSON.stringify({
          configured: true,
          configuredProvider: 'resend',
          resendConfigured: true,
          emailFromConfigured: true,
          sendingDomain: 'secops-zerotrust.io',
          domainVerified: true,
          domainVerificationStatus: 'verified',
          gmailServerOAuthConfigured: false,
          senderAddress: 'auth@secops-zerotrust.io',
          oauthClientId: null,
          oauthConsentTestingNote: ''
        }), { status: 200 });
      }
      if (url.endsWith('/api/auth/mfa/email/send')) {
        emailSendCalls += 1;
        await new Promise((r) => setTimeout(r, 40));
        return new Response(JSON.stringify({
          success: true,
          deliveryStatus: 'SENT',
          provider: 'resend',
          providerMessageId: 're_standalone_ui_999',
          recipientMasked: 'u***@secops-client.io',
          cooldownSeconds: 30,
          expiresInSeconds: 300
        }), { status: 200 });
      }
      return prevGlobalFetch(input, init);
    };

    const emvContainer = doc.createElement('div');
    doc.body.appendChild(emvContainer);
    const emvRoot = createRoot(emvContainer as any);
    let capturedOtp = '';

    const StandaloneEmvHarness = () => {
      const [digits, setDigits] = React.useState(['', '', '', '', '', '']);
      capturedOtp = digits.join('');
      return React.createElement(EmailMfaVerification, {
        challenge: {
          mfaSessionId: 'ch_standalone_1',
          username: 'resend_ui_user',
          emailMasked: 'u***@secops-client.io',
          emailMfaAvailable: true,
          methods: ['email_otp'],
          preferredMethod: 'email_otp',
          attemptsLeft: 5,
          expiresInSeconds: 300
        } as any,
        digits,
        loading: false,
        challengeSecondsLeft: 300,
        onDigitsChange: setDigits,
        onSubmitCode: () => {},
        standalone: true
      });
    };

    await React.act(async () => {
      emvRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(StandaloneEmvHarness)
        )
      );
    });
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });

    const okBtn = emvContainer.querySelectorAll('button').find((b: any) => b.textContent.includes('OK — Confirm & Send Code'));
    assert.ok(okBtn, 'Standalone EmailMfaVerification must render OK — Confirm & Send Code');

    // Click twice rapidly -> in-flight lock ensures only 1 request fires
    await React.act(async () => {
      okBtn!.click();
      okBtn!.click();
      await new Promise((r) => setTimeout(r, 80));
    });
    assert.strictEqual(emailSendCalls, 1, 'Duplicate rapid click must send only once');
    assert.ok(emvContainer.textContent.includes('re_standalone_ui_999'), 'SENT status must show Resend provider message ID');
    assert.ok(emvContainer.textContent.includes('OK — Confirm & Resend Code ('), 'Resend countdown must render after send');
    const emvQrBadge = emvContainer.querySelector('[data-testid="email-verify-qr-badge"]');
    assert.ok(emvQrBadge && emvQrBadge.querySelector('svg'), 'Email verification must display compact non-secret QR badge');

    const emvInputs = Array.from(emvContainer.querySelectorAll('input'));
    assert.strictEqual(emvInputs.length, 6);
    const emvSetter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(emvInputs[0]), 'value')?.set;
    await React.act(async () => {
      '654321'.split('').forEach((ch, idx) => {
        emvSetter?.call(emvInputs[idx], ch);
        emvInputs[idx].dispatchEvent(new (globalThis as any).Event('input', { bubbles: true }));
        emvInputs[idx].dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
      });
    });
    assert.strictEqual(capturedOtp, '654321');

    (globalThis as any).fetch = prevGlobalFetch;
    await React.act(async () => {
      emvRoot.unmount();
    });
    doc.body.removeChild(emvContainer);
    console.log('✔ PASS 7: UserDatabaseModal optional authEmail & standalone EmailMfaVerification UI verified');

    // =========================================================================
    // TEST 8: AuthenticatorQrComponent Fade-In UI, Camera QR Scanner Parser & TOTP Import
    // =========================================================================
    const parsedGood = parseTotpQrPayload(
      'otpauth://totp/ZeroTrust:alice_dev?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=ZeroTrust&algorithm=SHA1&digits=6&period=30'
    );
    assert.strictEqual(parsedGood.valid, true);
    assert.strictEqual(parsedGood.secret, 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP');
    assert.strictEqual(parsedGood.issuer, 'ZeroTrust');
    assert.strictEqual(parsedGood.account, 'alice_dev');

    const parsedInvalid = parseTotpQrPayload('https://not-an-otpauth-qr.example');
    assert.strictEqual(parsedInvalid.valid, false);

    // Mount AuthenticatorQrComponent unauthenticated first -> must render locked card
    const aqrContainer = doc.createElement('div');
    doc.body.appendChild(aqrContainer);
    const aqrRoot = createRoot(aqrContainer as any);
    await React.act(async () => {
      aqrRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AuthenticatorQrComponent, {
            isAuthenticated: false,
            secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
            confirmCode: '',
            busy: false,
            onConfirmCodeChange: () => {},
            onConfirmEnroll: () => {},
            onCancelEnroll: () => {},
            onImportScannedSecret: async () => true
          })
        )
      );
      await new Promise((r) => setTimeout(r, 30));
    });
    assert.ok(aqrContainer.querySelector('[data-testid="authenticator-qr-locked"]'), 'Unauthenticated AuthenticatorQrComponent must stay locked');
    assert.strictEqual(aqrContainer.querySelectorAll('svg').length, 1); // Lock icon only, no QR SVG

    // Mount authenticated AuthenticatorQrComponent -> protected state until backup confirmed -> Show QR Code reveals qrcode.react SVG + Scan Import / Cancel Scan switch
    await React.act(async () => {
      aqrRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AuthenticatorQrComponent, {
            isAuthenticated: true,
            accountName: 'alice_dev',
            pendingEnroll: {
              enrollmentId: 'totp_ui_anim_1',
              secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
              provisioningUri: 'otpauth://totp/ServerlessSecOps:alice_dev?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=ServerlessSecOps',
              issuer: 'ServerlessSecOps'
            },
            confirmCode: '',
            busy: false,
            onConfirmCodeChange: () => {},
            onConfirmEnroll: () => {},
            onCancelEnroll: () => {},
            onImportScannedSecret: async () => true,
            initialScannerOpen: false
          })
        )
      );
      await new Promise((r) => setTimeout(r, 40));
    });
    assert.ok(aqrContainer.textContent.includes('Scan QR Code in Google Authenticator / Authy'));
    assert.ok(aqrContainer.textContent.includes('Refreshes in '), '30s live countdown must render');

    const showQrBtnBefore = aqrContainer.querySelectorAll('button').find((b: any) => b.textContent.includes('Show QR Code'));
    assert.ok(showQrBtnBefore && showQrBtnBefore.disabled, 'Show QR Code must remain disabled until manual secret backup is confirmed');
    assert.strictEqual(aqrContainer.querySelector('[data-testid="authenticator-qr-svg-wrap"]'), null, 'QR SVG must be hidden until confirmed & toggled');

    const backupCheckbox = aqrContainer.querySelector('[data-testid="backup-confirm-checkbox"]') as any;
    assert.ok(backupCheckbox, 'Backup confirmation checkbox must render');
    await React.act(async () => {
      backupCheckbox.click();
      backupCheckbox.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 20));
    });

    const showQrBtnAfter = aqrContainer.querySelectorAll('button').find((b: any) => b.textContent.includes('Show QR Code'));
    assert.ok(showQrBtnAfter && !showQrBtnAfter.disabled, 'Show QR Code must enable after backup confirmation');
    await React.act(async () => {
      showQrBtnAfter!.click();
      await new Promise((r) => setTimeout(r, 40));
    });
    const qrSvgWrap = aqrContainer.querySelector('[data-testid="authenticator-qr-svg-wrap"]');
    assert.ok(qrSvgWrap && qrSvgWrap.querySelector('svg'), 'Clicking Show QR Code must fade in qrcode.react SVG');

    // Switch Display -> Scan Import -> Cancel Scan -> Display
    const scanImportBtn = aqrContainer.querySelectorAll('button').find((b: any) => b.textContent.includes('Scan Import'));
    assert.ok(scanImportBtn, 'Scan Import button must render');
    await React.act(async () => {
      scanImportBtn!.click();
      await new Promise((r) => setTimeout(r, 40));
    });
    assert.ok(aqrContainer.querySelector('[data-testid="totp-qr-scanner-panel"]'), 'Clicking Scan Import must open scanner view');

    const cancelScanBtn = aqrContainer.querySelectorAll('button').find((b: any) => b.textContent.includes('Cancel Scan'));
    assert.ok(cancelScanBtn, 'Cancel Scan button must render inside scanner view');
    await React.act(async () => {
      cancelScanBtn!.click();
      await new Promise((r) => setTimeout(r, 40));
    });
    assert.ok(aqrContainer.querySelector('[data-testid="authenticator-qr-card"]'), 'Clicking Cancel Scan must return to QR display view');

    await React.act(async () => {
      aqrRoot.unmount();
    });
    doc.body.removeChild(aqrContainer);

    // Mount SidebarNavigation + AuthModal harness to verify logged-in Recovery Codes (7 · 24h) menu & Notify Admin view
    const recMenuContainer = doc.createElement('div');
    doc.body.appendChild(recMenuContainer);
    const recMenuRoot = createRoot(recMenuContainer as any);
    const future24hIso = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    const prevRecFetch = globalThis.fetch;
    (globalThis as any).fetch = async (input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url.endsWith('/api/auth/email/status')) {
        return new Response(JSON.stringify({
          success: true,
          authEmail: null,
          emailMfaAvailable: false,
          totpEnrolled: false,
          recoveryCodesRemaining: 7,
          recoveryCodesExpiresAt: future24hIso
        }), { status: 200 });
      }
      return prevRecFetch(input, init);
    };

    const RecMenuHarness = () => {
      const [tab, setTab] = React.useState('account' as 'account' | 'recovery');
      const [authOpen, setAuthOpen] = React.useState(false);
      const mockSession: any = {
        token: 'hdr.eyJleHAiOjk5OTk5OTk5OTl9.sig',
        loginTime: '12:00:00',
        expiresInSeconds: 3600,
        user: {
          id: 'usr_rec_ui',
          username: 'AliceDev',
          password_hash: '•••',
          role: 'Developer',
          base_risk_score: 10,
          mfa_backup_codes_remaining: 7,
          recoveryCodesExpiresAt: future24hIso
        }
      };
      return React.createElement(
        React.Fragment,
        null,
        React.createElement(SidebarNavigation, {
          isOpen: true,
          onClose: () => {},
          activeTab: 'functions',
          onSelectTab: () => {},
          currentSession: mockSession,
          onOpenCloudGuide: () => {},
          onOpenDbModal: () => {},
          onOpenAuthModal: () => { setTab('account'); setAuthOpen(true); },
          onOpenRecoveryCodesMenu: () => { setTab('recovery'); setAuthOpen(true); }
        }),
        React.createElement(AuthModal, {
          isOpen: authOpen,
          initialTab: tab,
          onClose: () => setAuthOpen(false),
          users: [],
          currentSession: mockSession,
          onLoginSuccess: () => {},
          onLogout: () => {}
        })
      );
    };

    await React.act(async () => {
      recMenuRoot.render(
        React.createElement(ThemeProvider, null, React.createElement(RecMenuHarness))
      );
      await new Promise((r) => setTimeout(r, 40));
    });
    const sidebarRecBtn = recMenuContainer.querySelector('[data-testid="sidebar-recovery-codes-btn"]') as any;
    assert.ok(sidebarRecBtn, 'Logged-in SidebarNavigation must render Recovery Codes (7 · 24h) menu button');
    await React.act(async () => {
      sidebarRecBtn.click();
      await new Promise((r) => setTimeout(r, 60));
    });
    assert.ok(recMenuContainer.querySelector('[data-testid="recovery-codes-menu-panel"]'), 'Clicking Sidebar recovery option must open AuthModal recovery tab');
    assert.ok(recMenuContainer.textContent.includes('remaining'), 'Recovery tab must show live 24h expiration countdown');
    assert.ok(recMenuContainer.querySelector('[data-testid="notify-admin-recovery-btn"]'), 'Recovery tab must render Notify Admin (saidineshreddyp255@gmail.com) button');

    (globalThis as any).fetch = prevRecFetch;
    await React.act(async () => {
      recMenuRoot.unmount();
    });
    doc.body.removeChild(recMenuContainer);

    // Verify backend /api/auth/mfa/totp/import on Express using live computed code
    const liveImportCode = await computeBrowserTotpCode('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP');
    const badPwdImport = await originalFetch(`${baseUrl}/api/auth/mfa/totp/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({
        secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
        currentPassword: 'WrongPassword!',
        code: liveImportCode
      })
    });
    assert.strictEqual(badPwdImport.status, 401, 'TOTP import must enforce password reauthentication');

    const importTestUname = `TotpImport_${Date.now()}`;
    const importTestPwd = 'StrongTotpImport!2026';
    userRepository.create({
      username: importTestUname,
      password: importTestPwd,
      role: 'Developer',
      base_risk_score: 10,
      status: 'APPROVED'
    });
    const impUser = userRepository.findByUsername(importTestUname)!;
    const impToken = signJwt({
      sub: impUser.id,
      username: impUser.username,
      role: impUser.role,
      jti: `jti_imp_${crypto.randomBytes(4).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: impUser.id,
      username: impUser.username,
      role: impUser.role,
      token: impToken,
      expiresInSeconds: 3600
    });

    const goodImportRes = await originalFetch(`${baseUrl}/api/auth/mfa/totp/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${impToken}` },
      body: JSON.stringify({
        secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
        currentPassword: importTestPwd,
        code: liveImportCode
      })
    });
    const goodImportJson: any = await goodImportRes.json();
    assert.strictEqual(goodImportRes.status, 200);
    assert.strictEqual(goodImportJson.user.totp_enrolled, true);
    console.log('✔ PASS 8: AuthenticatorQrComponent fade-in animation, QR parser & protected TOTP import verified');

    // =========================================================================
    // TEST 9: UserDatabaseModal Recovery Codes Tab (7 · 24h + Generate) & PersonalEmailMfaCard Admin/User Monthly Views
    // =========================================================================
    const { setActiveAuthToken: setAuthTok9 } = await import('../src/utils/authTokenStore.ts');
    setAuthTok9(adminToken);

    const recTabContainer = doc.createElement('div');
    doc.body.appendChild(recTabContainer);
    const recTabRoot = createRoot(recTabContainer as any);

    await React.act(async () => {
      recTabRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(UserDatabaseModal, {
            isOpen: true,
            onClose: () => {},
            users: [
              {
                id: 'usr_rec_tab_1',
                username: uiUname,
                password_hash: '•••',
                role: 'Developer',
                base_risk_score: 15,
                status: 'APPROVED',
                mfa_backup_codes_remaining: 4
              } as any
            ],
            onAddUser: async () => ({ success: true }),
            onDeleteUser: () => {},
            onToggleRole: () => {},
            onUpdateBaseRisk: () => {}
          })
        )
      );
      await new Promise((r) => setTimeout(r, 40));
    });

    const recTabBtn = recTabContainer.querySelector('[data-testid="tab-recovery-codes"]') as any;
    assert.ok(recTabBtn, 'UserDatabaseModal must render Recovery Codes (7 · 24h) tab');
    await React.act(async () => {
      recTabBtn.click();
      await new Promise((r) => setTimeout(r, 80));
    });

    const adminRecView = recTabContainer.querySelector('[data-testid="admin-recovery-codes-view"]');
    assert.ok(adminRecView, 'Clicking Recovery Codes tab must display Admin Active Recovery Codes View');

    const genBtn = recTabContainer.querySelector(`[data-testid="generate-recovery-${uiUname}"]`) as any;
    assert.ok(genBtn, 'Admin Recovery Codes View must render Generate button per principal');
    await React.act(async () => {
      genBtn.click();
      await new Promise((r) => setTimeout(r, 120));
    });
    assert.ok(
      recTabContainer.textContent.includes('Protected Single-Use Recovery Codes Issued') &&
      recTabContainer.textContent.includes('7 single-use emergency bypass codes (24h expiry)'),
      'Clicking Generate must issue 7 single-use codes with 24h expiry dialog'
    );

    setAuthTok9(null);
    await React.act(async () => {
      recTabRoot.unmount();
    });
    doc.body.removeChild(recTabContainer);

    // 9B: PersonalEmailMfaCard renders Admin Direct Activation for Admin and Monthly Renewal (+30d) for regular users
    const pemContainer = doc.createElement('div');
    doc.body.appendChild(pemContainer);
    const pemRoot = createRoot(pemContainer as any);

    await React.act(async () => {
      pemRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(PersonalEmailMfaCard, {
            currentSession: {
              token: adminToken,
              loginTime: '12:00:00',
              expiresInSeconds: 3600,
              user: { id: adminUser.id, username: 'secops_admin', password_hash: '•••', role: 'Super Administrator', base_risk_score: 5 }
            },
            emailStatus: {
              isAdmin: true,
              defaultAdminEmail: 'saidineshreddyp255@gmail.com',
              authEmail: 'saidineshreddyp255@gmail.com',
              emailMfaAvailable: true
            },
            emailStatusLoading: false,
            onRefreshStatus: async () => {}
          })
        )
      );
      await new Promise((r) => setTimeout(r, 30));
    });
    assert.ok(pemContainer.querySelector('[data-testid="admin-direct-email-panel"]'), 'Admin must see direct email activation panel');
    assert.ok(pemContainer.querySelector('[data-testid="admin-direct-email-btn"]'), 'Admin must see Direct Enter & Verify button');
    assert.ok(pemContainer.textContent.includes('saidineshreddyp255@gmail.com'));

    await React.act(async () => {
      pemRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(PersonalEmailMfaCard, {
            currentSession: {
              token: 'usr.tok.val',
              loginTime: '12:00:00',
              expiresInSeconds: 3600,
              user: { id: 'usr_reg_9', username: 'AliceDev', password_hash: '•••', role: 'Developer', base_risk_score: 10 }
            },
            emailStatus: {
              isAdmin: false,
              defaultAdminEmail: 'saidineshreddyp255@gmail.com',
              authEmail: 'alice@example.com',
              authEmailVerified: true,
              authEmailApproved: true,
              authEmailMonthlyExpired: true,
              emailMfaAvailable: false
            },
            emailStatusLoading: false,
            onRefreshStatus: async () => {}
          })
        )
      );
      await new Promise((r) => setTimeout(r, 30));
    });
    assert.ok(pemContainer.querySelector('[data-testid="request-monthly-renewal-btn"]'), 'User must see Request 21-Day Renewal (+21d) button');
    assert.ok(pemContainer.textContent.includes('21-Day Permission Expired'));

    await React.act(async () => {
      pemRoot.unmount();
    });
    doc.body.removeChild(pemContainer);
    console.log('✔ PASS 9: UserDatabaseModal Recovery Codes (7 · 24h) tab + PersonalEmailMfaCard Admin/User monthly UI verified');

    console.log('\nALL RECOVERY CONCURRENCY, LOCAL D1 PERSISTENCE, HEATMAP & UI/REALTIME TESTS PASSED (9/9)\n');
  } finally {
    globalThis.fetch = originalFetch;
    if (originalEventSource) (globalThis as any).EventSource = originalEventSource;
    else delete (globalThis as any).EventSource;

    await new Promise<void>((resolve) => server.close(() => resolve()));
    db.close();
    for (const basePath of [tmpExpressDbPath, tmpWorkerPersistDbPath]) {
      for (const ext of ['', '-wal', '-shm']) {
        const f = `${basePath}${ext}`;
        if (fs.existsSync(f)) {
          try {
            fs.unlinkSync(f);
          } catch {
            // ignore
          }
        }
      }
    }
  }
}

runTests().catch((err) => {
  console.error('❌ Recovery/UI/Realtime Test Failed:', err);
  process.exit(1);
});
