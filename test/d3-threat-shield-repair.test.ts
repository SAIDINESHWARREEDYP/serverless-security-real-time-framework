/**
 * Regression Suite: D3 Threat Shield Accuracy, Malformed-Input Hardening,
 * Telemetry-Source Attribution, Audit Generation Resets, Color-Blind Palettes & Spawn Coordination
 *
 * Purely in-memory UI/unit test (never touches server/data/security_framework.sqlite).
 */

import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';

function installDomShim() {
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
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(fn);
    }
    removeEventListener(type: string, fn: Function) {
      this.listeners.get(type)?.delete(fn);
    }
    dispatchEvent(event: MiniEvent) {
      event.target = event.target || this;
      let cur: MiniNode | null = this;
      while (cur) {
        event.currentTarget = cur;
        const set = cur.listeners.get(event.type);
        if (set) {
          for (const fn of [...set]) {
            fn.call(cur, event);
          }
        }
        cur = event.bubbles ? cur.parentNode : null;
      }
      return !event.defaultPrevented;
    }
    get nodeValue(): string {
      return this._text;
    }
    set nodeValue(val: string) {
      this._text = String(val ?? '');
    }
    get textContent(): string {
      if (this.nodeType === 3 || this.nodeType === 8) return this._text;
      return this.childNodes.map((c) => c.textContent).join('');
    }
    set textContent(val: string) {
      if (this.nodeType === 3 || this.nodeType === 8) {
        this._text = String(val ?? '');
      } else {
        for (const c of [...this.childNodes]) this.removeChild(c);
        if (val !== '' && val !== null && val !== undefined) {
          this.appendChild(new MiniNode(3, '#text', this.ownerDocument));
          this.childNodes[0]._text = String(val);
        }
      }
    }
  }

  function createMiniStyle(): Record<string, any> {
    const map: Record<string, string> = {};
    return new Proxy(map, {
      get(target, prop) {
        if (prop === 'setProperty') {
          return (k: string, v: string) => {
            target[String(k)] = String(v ?? '');
          };
        }
        if (prop === 'getPropertyValue') {
          return (k: string) => target[String(k)] ?? '';
        }
        if (prop === 'removeProperty') {
          return (k: string) => {
            const key = String(k);
            const prev = target[key] ?? '';
            delete target[key];
            return prev;
          };
        }
        return target[prop as string] ?? '';
      },
      set(target, prop, value) {
        target[prop as string] = String(value ?? '');
        return true;
      }
    });
  }

  class MiniElement extends MiniNode {
    tagName: string;
    attributes = new Map<string, string>();
    style: Record<string, any> = createMiniStyle();
    _value = '';
    selected = false;
    checked = false;
    disabled = false;
    namespaceURI = 'http://www.w3.org/1999/xhtml';

    constructor(tagName: string, ownerDocument: any, ns = 'http://www.w3.org/1999/xhtml') {
      super(1, tagName.toUpperCase(), ownerDocument);
      this.tagName = tagName.toUpperCase();
      this.namespaceURI = ns;
    }
    get value() {
      return this._value;
    }
    set value(v: string) {
      this._value = String(v ?? '');
      if (this.tagName === 'SELECT') {
        for (const opt of this.querySelectorAll('option')) {
          opt.selected = opt.getAttribute('value') === this._value || opt._value === this._value;
        }
      }
    }
    get id() {
      return this.attributes.get('id') || '';
    }
    set id(v: string) {
      this.setAttribute('id', v);
    }
    get className() {
      return this.attributes.get('class') || '';
    }
    set className(v: string) {
      this.setAttribute('class', v);
    }
    get options() {
      return this.querySelectorAll('option');
    }
    get transform() {
      return { baseVal: { consolidate: () => null } };
    }
    get classList() {
      const getList = () => new Set((this.attributes.get('class') || '').split(/\s+/).filter(Boolean));
      const save = (set: Set<string>) => {
        this.attributes.set('class', Array.from(set).join(' '));
      };
      return {
        add: (...cls: string[]) => {
          const s = getList();
          cls.forEach((c) => c && s.add(c));
          save(s);
        },
        remove: (...cls: string[]) => {
          const s = getList();
          cls.forEach((c) => s.delete(c));
          save(s);
        },
        contains: (c: string) => getList().has(c),
        toggle: (c: string) => {
          const s = getList();
          if (s.has(c)) s.delete(c);
          else s.add(c);
          save(s);
        }
      };
    }
    setAttribute(name: string, val: any) {
      this.attributes.set(name, String(val));
      if (name === 'value') this._value = String(val);
      if (name === 'disabled') this.disabled = Boolean(val);
    }
    getAttribute(name: string) {
      return this.attributes.get(name) ?? null;
    }
    removeAttribute(name: string) {
      this.attributes.delete(name);
      if (name === 'disabled') this.disabled = false;
    }
    hasAttribute(name: string) {
      return this.attributes.has(name);
    }
    getBoundingClientRect() {
      return { width: 900, height: 285, top: 0, left: 0, bottom: 285, right: 900, x: 0, y: 0 };
    }
    getBBox() {
      return { x: 0, y: 0, width: 48, height: 16 };
    }
    focus() {}
    blur() {}
    click() {
      this.dispatchEvent(new MiniEvent('click', { bubbles: true, cancelable: true }));
    }
    querySelectorAll(selector: string): MiniElement[] {
      const results: MiniElement[] = [];
      const parts = selector
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const matchesSingle = (el: MiniElement, sel: string): boolean => {
        if (sel === '*') return true;
        if (sel.startsWith('#')) return el.attributes.get('id') === sel.slice(1);
        if (sel.startsWith('.')) return (el.attributes.get('class') || '').split(/\s+/).includes(sel.slice(1));
        if (sel.startsWith('[')) {
          const m = sel.match(/^\[([^=\]]+)(?:="([^"]*)")?\]$/);
          if (!m) return false;
          const attrVal = el.attributes.get(m[1]);
          return m[2] !== undefined ? attrVal === m[2] : attrVal !== undefined;
        }
        const dotIdx = sel.indexOf('.');
        if (dotIdx > 0) {
          const tag = sel.slice(0, dotIdx).toLowerCase();
          const cls = sel.slice(dotIdx + 1);
          return (
            el.tagName.toLowerCase() === tag &&
            (el.attributes.get('class') || '').split(/\s+/).includes(cls)
          );
        }
        return el.tagName.toLowerCase() === sel.toLowerCase();
      };
      const visit = (node: MiniNode) => {
        for (const c of node.childNodes) {
          if (c instanceof MiniElement) {
            if (parts.some((p) => matchesSingle(c, p))) results.push(c);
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
    createElementNS(ns: string, tag: string) {
      return new MiniElement(tag, this, ns);
    }
    createTextNode(text: string) {
      const n = new MiniNode(3, '#text', this);
      n._text = String(text ?? '');
      return n;
    }
    createComment(text: string) {
      const n = new MiniNode(8, '#comment', this);
      n._text = String(text ?? '');
      return n;
    }
    createDocumentFragment() {
      return new MiniNode(11, '#document-fragment', this);
    }
    getElementById(id: string) {
      return this.documentElement.querySelector(`#${id}`);
    }
    querySelector(sel: string) {
      return this.documentElement.querySelector(sel);
    }
    querySelectorAll(sel: string) {
      return this.documentElement.querySelectorAll(sel);
    }
  }

  class MiniIFrameElement extends MiniElement {}
  const doc = new MiniDocument();
  (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
  (globalThis as any).window = globalThis;
  (globalThis as any).document = doc;
  (globalThis as any).Document = MiniDocument;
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
  (globalThis as any).matchMedia = () => ({
    matches: false,
    media: '',
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {}
  });
  (globalThis as any).ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  (globalThis as any).requestAnimationFrame = (cb: (ts: number) => void) => setTimeout(() => cb(Date.now()), 0);
  (globalThis as any).cancelAnimationFrame = (id: any) => clearTimeout(id);
  (globalThis as any).getComputedStyle = () => ({
    getPropertyValue: () => '',
    fontSize: '11px',
    fontFamily: 'monospace'
  });
  (globalThis as any).addEventListener = () => {};
  (globalThis as any).removeEventListener = () => {};
  (globalThis as any).scrollX = 0;
  (globalThis as any).scrollY = 0;
  (globalThis as any).innerWidth = 1280;
  (globalThis as any).innerHeight = 800;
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
  return { doc };
}

async function runTests() {
  console.log('\n=== RUNNING D3 THREAT SHIELD ACCURACY, HARDENING & LIFECYCLE REGRESSION SUITE ===\n');
  const { doc } = installDomShim();
  const originalFetch = globalThis.fetch;

  // Stub background fetches from AICloudThreatShield mount (/api/v1/ai/status, /api/security/ai-threats)
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ configured: false, threats: [] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    })) as any;

  try {
    const React = await import('react');
    const ReactDOMClient = await import('react-dom/client');
    const { ThemeProvider, useTheme } = await import('../src/context/ThemeContext.tsx');
    const {
      AICloudThreatShield,
      THREAT_SHIELD_PALETTES,
      getThreatStatusPresentation,
      sanitizeRiskScore,
      buildPerimeterFlowNodes,
      resolveTelemetrySourcePresentation,
      createInitialAuditGenerationState,
      reconcileAuditLogGeneration,
      createFlowSpawnCoordinator,
      claimCoordinatedSpawn
    } = await import('../src/components/AICloudThreatShield.tsx');
    const { DeveloperWorkbench } = await import('../src/components/DeveloperWorkbench.tsx');

    // =========================================================================
    // TEST 1: Explicit telemetry-source differentiation (Local vs Worker vs Synthetic vs Unspecified)
    // =========================================================================
    const validRealNodes = buildPerimeterFlowNodes(
      [
        {
          id: 101,
          timestamp: '2026-12-09T10:00:00.000Z',
          username: 'secops_admin',
          requested_function: '/api/system/overview',
          calculated_risk: 10,
          status: 'ALLOWED',
          reason: 'Verified',
          event_type: 'INVOCATION_ALLOWED'
        },
        {
          id: 102,
          timestamp: '2026-12-09T10:00:01.000Z',
          username: 'threat_actor',
          requested_function: '/api/purgeColdStorageBackups',
          calculated_risk: 95,
          status: 'BLOCKED',
          reason: 'RBAC Violation',
          event_type: 'RBAC_VIOLATION'
        }
      ],
      [],
      null,
      'secops_admin'
    );
    assert.strictEqual(validRealNodes.length, 2);
    assert.strictEqual(validRealNodes[0].status, 'ALLOWED');
    assert.strictEqual(validRealNodes[1].status, 'BLOCKED');
    assert.strictEqual(validRealNodes.every((n) => n.isSynthetic === false), true);

    const localPres = resolveTelemetrySourcePresentation(
      { source: 'LOCAL_EXPRESS_SQLITE', verified: true, endpoint: '/api/system/overview' },
      validRealNodes
    );
    assert.strictEqual(localPres.effectiveSource, 'LOCAL_EXPRESS_SQLITE');
    assert.strictEqual(localPres.verified, true);
    assert.ok(localPres.badgeLabel.includes('LOCAL EXPRESS / SQLITE'));
    assert.ok(!localPres.ingressNodes.some((n) => n.label.includes('Cloudflare') || n.label.includes('Worker Edge')));
    assert.ok(localPres.originNodes.some((n) => n.label.includes('Local SQLite Ledger')));

    const workerPres = resolveTelemetrySourcePresentation(
      { source: 'CLOUDFLARE_WORKER', verified: true, endpoint: 'https://edge.example.workers.dev' },
      validRealNodes
    );
    assert.strictEqual(workerPres.effectiveSource, 'CLOUDFLARE_WORKER');
    assert.strictEqual(workerPres.verified, true);
    assert.ok(workerPres.badgeLabel.includes('CLOUDFLARE WORKER (VERIFIED)'));
    assert.ok(workerPres.originNodes.some((n) => n.label.includes('D1 Audit Ledger')));

    // Unverified Cloudflare claim or unspecified source MUST NOT claim Cloudflare Worker telemetry
    const unverifiedWorkerPres = resolveTelemetrySourcePresentation(
      { source: 'CLOUDFLARE_WORKER', verified: false },
      validRealNodes
    );
    assert.strictEqual(unverifiedWorkerPres.effectiveSource, 'LOCAL_EXPRESS_SQLITE');
    assert.strictEqual(unverifiedWorkerPres.verified, false);
    assert.ok(unverifiedWorkerPres.badgeLabel.includes('Unverified'));

    const missingSourcePres = resolveTelemetrySourcePresentation(undefined, validRealNodes);
    assert.strictEqual(missingSourcePres.effectiveSource, 'LOCAL_EXPRESS_SQLITE');
    assert.ok(missingSourcePres.badgeLabel.includes('Source Unspecified'));

    // Empty logs -> synthetic demo fallback even if caller passed LOCAL or CLOUDFLARE source
    const emptyFallbackNodes = buildPerimeterFlowNodes([], [], null, 'cloud_dev');
    assert.strictEqual(emptyFallbackNodes.length, 3);
    assert.strictEqual(emptyFallbackNodes.every((n) => n.isSynthetic === true), true);
    const emptyPres = resolveTelemetrySourcePresentation(
      { source: 'CLOUDFLARE_WORKER', verified: true },
      emptyFallbackNodes
    );
    assert.strictEqual(emptyPres.effectiveSource, 'SYNTHETIC_DEMO');
    assert.strictEqual(emptyPres.isSyntheticFallback, true);
    assert.ok(emptyPres.badgeLabel.includes('SYNTHETIC DEMO'));
    assert.ok(emptyPres.subtitle.includes('Simulated baseline packets'));

    console.log('✔ PASS 1: Explicit telemetry-source representation (LOCAL_EXPRESS_SQLITE, CLOUDFLARE_WORKER, SYNTHETIC_DEMO & unspecified)');

    // =========================================================================
    // TEST 2: Malformed-input protection (never throw, never NaN%/Infinity%, never silently ALLOWED)
    // =========================================================================
    assert.deepStrictEqual(sanitizeRiskScore(NaN, 50), { score: 50, valid: false });
    assert.deepStrictEqual(sanitizeRiskScore(Infinity, 50), { score: 50, valid: false });
    assert.deepStrictEqual(sanitizeRiskScore(-Infinity, 50), { score: 50, valid: false });
    assert.deepStrictEqual(sanitizeRiskScore('not-a-number', 50), { score: 50, valid: false });
    assert.deepStrictEqual(sanitizeRiskScore(142, 0), { score: 100, valid: true });
    assert.deepStrictEqual(sanitizeRiskScore(-12, 0), { score: 0, valid: true });

    const malformedFlows = buildPerimeterFlowNodes(
      [
        null as any,
        undefined as any,
        'corrupt-string' as any,
        42 as any,
        ['nested-array'] as any,
        { id: 1, status: 'ALLOWED', calculated_risk: NaN, requested_function: '/api/x' } as any,
        { id: 2, status: 'ALLOWED', calculated_risk: Infinity, requested_function: '/api/y' } as any,
        { id: undefined, status: 'ALLOWED', calculated_risk: 10, requested_function: '/api/z' } as any,
        { id: 3, status: 'UNKNOWN_STATUS', calculated_risk: 'abc' as any, requested_function: null as any } as any,
        { id: 4, status: 'BLOCKED', calculated_risk: Infinity, requested_function: '/api/blocked' } as any,
        {
          id: 5,
          timestamp: '2026-12-09T10:05:00.000Z',
          username: 'valid_user',
          requested_function: '/api/valid',
          calculated_risk: 15,
          status: 'ALLOWED',
          reason: 'Valid'
        }
      ],
      [
        null as any,
        { id: 't1', threatCategory: 999 as any, threatDetected: 'nope' as any, riskScore: NaN } as any
      ],
      {
        threatDetected: undefined as any,
        threatCategory: { bad: true } as any,
        severity: 'LOW',
        riskScore: Infinity,
        matchedIndicators: [],
        explanation: '',
        mitigationAction: '',
        cloudRule: '',
        timestamp: ''
      } as any,
      ''
    );

    assert.ok(malformedFlows.length >= 6, 'Valid & safely quarantined entries must survive without throwing');
    for (const node of malformedFlows) {
      assert.ok(Number.isFinite(node.riskScore) && node.riskScore >= 0 && node.riskScore <= 100, `Risk must be finite 0..100, got ${node.riskScore}`);
      assert.strictEqual(typeof node.target, 'string');
      assert.strictEqual(typeof node.username, 'string');
    }
    // Check malformed entries NEVER became verified ALLOWED
    const node1 = malformedFlows.find((n) => n.id === 'audit_1');
    const node2 = malformedFlows.find((n) => n.id === 'audit_2');
    const node3 = malformedFlows.find((n) => n.id === 'audit_3');
    const node4 = malformedFlows.find((n) => n.id === 'audit_4');
    const node5 = malformedFlows.find((n) => n.id === 'audit_5');
    assert.strictEqual(node1?.status, 'UNVERIFIED', 'NaN risk ALLOWED log must be downgraded to UNVERIFIED');
    assert.strictEqual(node2?.status, 'UNVERIFIED', 'Infinity risk ALLOWED log must be downgraded to UNVERIFIED');
    assert.strictEqual(node3?.status, 'UNVERIFIED', 'Unknown status must never become ALLOWED');
    assert.strictEqual(node4?.status, 'BLOCKED', 'Valid BLOCKED status must remain BLOCKED with bounded risk');
    assert.strictEqual(node4?.riskScore, 100);
    assert.strictEqual(node5?.status, 'ALLOWED', 'Valid ALLOWED record must remain ALLOWED');

    // Non-array auditLogs and threatHistory
    const nonArrayFallback = buildPerimeterFlowNodes('not-an-array' as any, { nope: true } as any, null, 'dev');
    assert.strictEqual(nonArrayFallback.length, 3);
    assert.strictEqual(nonArrayFallback.every((n) => n.isSynthetic === true), true);

    console.log('✔ PASS 2: Malformed-input hardening (non-arrays, null/primitives, NaN/Infinity risk, invalid categories, no silent ALLOWED)');

    // =========================================================================
    // TEST 3: Audit ID reset/reseed detection & incoming/periodic spawn coordination
    // =========================================================================
    let genState = createInitialAuditGenerationState();
    const gen1 = reconcileAuditLogGeneration(genState, validRealNodes);
    assert.strictEqual(gen1.resetDetected, true);
    assert.strictEqual(gen1.nextState.generation, 1);
    assert.strictEqual(gen1.newIncomingNode?.id, 'audit_101');
    genState = gen1.nextState;

    // Identical batch rerender -> no reset, no duplicate incoming event
    const sameBatch = reconcileAuditLogGeneration(genState, validRealNodes);
    assert.strictEqual(sameBatch.resetDetected, false);
    assert.strictEqual(sameBatch.newIncomingNode, null);

    // Clear logs -> generation resets cleanly
    const cleared = reconcileAuditLogGeneration(genState, emptyFallbackNodes);
    assert.strictEqual(cleared.resetDetected, true);
    assert.strictEqual(cleared.nextState.generation, 2);
    assert.strictEqual(cleared.newIncomingNode, null);
    genState = cleared.nextState;

    // Reseed with lower ID (id: 1) -> accepted immediately without remount!
    const reseededLow = buildPerimeterFlowNodes(
      [
        {
          id: 1,
          timestamp: '2026-12-09T11:00:00.000Z',
          username: 'cloud_dev',
          requested_function: 'getDashboardMetrics',
          calculated_risk: 12,
          status: 'ALLOWED',
          reason: 'Reseeded'
        },
        {
          id: 2,
          timestamp: '2026-12-09T10:59:59.000Z',
          username: 'threat_actor',
          requested_function: '/api/secrets',
          calculated_risk: 92,
          status: 'BLOCKED',
          reason: 'Denied'
        }
      ],
      [],
      null,
      'cloud_dev'
    );
    const afterReseed = reconcileAuditLogGeneration(genState, reseededLow);
    assert.strictEqual(afterReseed.resetDetected, true);
    assert.strictEqual(afterReseed.nextState.generation, 3);
    assert.strictEqual(afterReseed.newIncomingNode?.id, 'audit_1');
    genState = afterReseed.nextState;

    // Direct jump from higher IDs (id: 500) to lower IDs (id: 10) without empty frame -> reset detected!
    const directDrop = buildPerimeterFlowNodes(
      [
        {
          id: 10,
          timestamp: '2026-12-09T11:05:00.000Z',
          username: 'secops_admin',
          requested_function: '/api/system/overview',
          calculated_risk: 5,
          status: 'ALLOWED',
          reason: 'New epoch'
        }
      ],
      [],
      null,
      'secops_admin'
    );
    const highBatch = reconcileAuditLogGeneration(createInitialAuditGenerationState(), [
      { ...reseededLow[0], id: 'audit_500', numericAuditId: 500 }
    ]);
    const directDropCheck = reconcileAuditLogGeneration(highBatch.nextState, directDrop);
    assert.strictEqual(directDropCheck.resetDetected, true);
    assert.strictEqual(directDropCheck.newIncomingNode?.id, 'audit_10');

    // Monotonic append (id: 1 -> id: 3 prepended) -> incremental incoming spawn without reset
    const appendedBatch = [
      {
        id: 'audit_3',
        username: 'threat_actor',
        target: '/api/newThreat',
        status: 'BLOCKED' as const,
        riskScore: 99,
        eventType: 'RBAC_VIOLATION',
        timestamp: '2026-12-09T11:01:00.000Z',
        sourceLane: 0 as const,
        targetLane: 1 as const,
        isSynthetic: false,
        numericAuditId: 3
      },
      ...reseededLow
    ];
    const appendCheck = reconcileAuditLogGeneration(genState, appendedBatch);
    assert.strictEqual(appendCheck.resetDetected, false);
    assert.strictEqual(appendCheck.newIncomingNode?.id, 'audit_3');

    // Coordination test: initial spawn + incoming effect on same initial node MUST NOT spawn twice;
    // periodic tick right after incoming spawn MUST NOT re-animate the same incoming node!
    const coord = createFlowSpawnCoordinator();
    const firstInitial = claimCoordinatedSpawn(coord, appendedBatch, 'initial', appendedBatch[0], 1000);
    assert.strictEqual(firstInitial?.id, 'audit_3');
    const duplicateInitialIncoming = claimCoordinatedSpawn(coord, appendedBatch, 'incoming', appendedBatch[0], 1005);
    assert.strictEqual(duplicateInitialIncoming, null, 'Initial node already spawned by loop startup must not spawn twice');

    const incomingNew = claimCoordinatedSpawn(coord, appendedBatch, 'incoming', appendedBatch[1], 2500);
    assert.strictEqual(incomingNew?.id, 'audit_1');
    // Periodic tick firing 100ms after incomingNew -> suppressed so simultaneous animation does not collide
    const tooClosePeriodic = claimCoordinatedSpawn(coord, appendedBatch, 'periodic', null, 2600);
    assert.strictEqual(tooClosePeriodic, null);
    // Periodic tick after 980ms -> advances to next distinct node (audit_2), not repeating audit_1!
    const nextPeriodic = claimCoordinatedSpawn(coord, appendedBatch, 'periodic', null, 3480);
    assert.strictEqual(nextPeriodic?.id, 'audit_2');

    console.log('✔ PASS 3: Audit ID reset/reseed detection & coordinated incoming/periodic spawn deduplication verified');

    // =========================================================================
    // TEST 4: Full React DOM lifecycle — Telemetry labels, Malformed UI safety, Color-Blind Palettes,
    // Play/Pause/Replay, and DeveloperWorkbench integration
    // =========================================================================
    const mountNode = doc.createElement('div');
    doc.body.appendChild(mountNode);
    const root = ReactDOMClient.createRoot(mountNode as any);

    // 4A. Render with omitted telemetrySource -> must NOT claim Cloudflare Worker telemetry
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AICloudThreatShield, {
            currentUsername: 'secops_admin',
            userRole: 'Admin',
            auditLogs: [
              {
                id: 201,
                timestamp: '2026-12-09T11:10:00Z',
                username: 'threat_actor',
                requested_function: '/api/purgeColdStorageBackups',
                calculated_risk: 96,
                status: 'BLOCKED',
                reason: 'Blocked'
              },
              {
                id: 202,
                timestamp: '2026-12-09T11:10:01Z',
                username: 'secops_admin',
                requested_function: '/api/system/overview',
                calculated_risk: 8,
                status: 'ALLOWED',
                reason: 'Allowed'
              }
            ]
          })
        )
      );
    });

    const sourceBadge1 = doc.getElementById('threat-shield-telemetry-source');
    assert.ok(sourceBadge1, 'Telemetry source badge must render');
    assert.strictEqual(sourceBadge1!.getAttribute('data-telemetry-source'), 'LOCAL_EXPRESS_SQLITE');
    assert.ok(sourceBadge1!.textContent.includes('Source Unspecified'));
    assert.ok(!mountNode.textContent.includes('Anycast Edge PoP'), 'Unspecified source must not display Cloudflare PoP labels');
    assert.ok(mountNode.textContent.includes('Local SQLite Ledger'));

    // 4B. Render with explicit verified LOCAL_EXPRESS_SQLITE
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AICloudThreatShield, {
            currentUsername: 'secops_admin',
            userRole: 'Admin',
            telemetrySource: { source: 'LOCAL_EXPRESS_SQLITE', verified: true, endpoint: '/api/system/overview' },
            auditLogs: [
              {
                id: 201,
                timestamp: '2026-12-09T11:10:00Z',
                username: 'threat_actor',
                requested_function: '/api/purgeColdStorageBackups',
                calculated_risk: 96,
                status: 'BLOCKED',
                reason: 'Blocked'
              }
            ]
          })
        )
      );
    });
    assert.strictEqual(doc.getElementById('threat-shield-telemetry-source')?.getAttribute('data-telemetry-verified'), 'true');
    assert.ok(mountNode.textContent.includes('not Cloudflare edge telemetry'));

    // 4C. Render with explicit verified CLOUDFLARE_WORKER
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AICloudThreatShield, {
            currentUsername: 'secops_admin',
            userRole: 'Admin',
            telemetrySource: { source: 'CLOUDFLARE_WORKER', verified: true, endpoint: 'https://edge.workers.dev' },
            auditLogs: [
              {
                id: 301,
                timestamp: '2026-12-09T11:11:00Z',
                username: 'edge_client',
                requested_function: '/api/v1/verify/invoke',
                calculated_risk: 15,
                status: 'ALLOWED',
                reason: 'Verified'
              }
            ]
          })
        )
      );
    });
    assert.strictEqual(doc.getElementById('threat-shield-telemetry-source')?.getAttribute('data-telemetry-source'), 'CLOUDFLARE_WORKER');
    assert.ok(mountNode.textContent.includes('CLOUDFLARE WORKER (VERIFIED)'));
    assert.ok(mountNode.textContent.includes('D1 Audit Ledger'));

    // 4D. Color-blind palette selector, Play/Pause/Replay, empty logs, and malformed logs without NaN%
    const paletteSelect = doc.body
      .querySelectorAll('select')
      .find((el) => el.getAttribute('aria-label') === 'Threat shield color palette');
    assert.ok(paletteSelect, 'Color-blind palette selector must render');
    assert.strictEqual(THREAT_SHIELD_PALETTES.okabeIto.allowed.primary, '#0072B2');
    assert.ok(
      paletteSelect!.querySelectorAll('option').some((opt) => opt.getAttribute('value') === 'okabeIto'),
      'Okabe-Ito color-blind palette option must render'
    );

    // Verify Pause, Resume, Replay buttons work & pause interrupts active D3 flow nodes
    const buttons = doc.body.querySelectorAll('button');
    const pauseBtn = buttons.find((b) => b.textContent.includes('Pause'));
    const replayBtn = buttons.find((b) => b.textContent.includes('Replay Flow'));
    assert.ok(pauseBtn && replayBtn, 'Pause and Replay Flow controls must render');

    await React.act(async () => {
      pauseBtn!.click();
    });
    const flowLayer = doc.body.querySelector('.d3-flow-layer');
    assert.strictEqual(flowLayer?.querySelectorAll('.d3-request-node').length ?? 0, 0, 'Pausing must interrupt and remove active D3 nodes');

    const resumeBtn = doc.body.querySelectorAll('button').find((b) => b.textContent.includes('Resume'));
    assert.ok(resumeBtn, 'Resume label must appear when paused');
    await React.act(async () => {
      resumeBtn!.click();
    });
    await React.act(async () => {
      replayBtn!.click();
    });

    // Render empty logs + malformed risk entries -> no NaN%, no Infinity%, honest SYNTHETIC_DEMO on empty
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AICloudThreatShield, {
            currentUsername: 'cloud_dev',
            userRole: 'Developer',
            telemetrySource: { source: 'LOCAL_EXPRESS_SQLITE', verified: true },
            auditLogs: []
          })
        )
      );
    });
    assert.strictEqual(doc.getElementById('threat-shield-telemetry-source')?.getAttribute('data-telemetry-source'), 'SYNTHETIC_DEMO');
    assert.ok(mountNode.textContent.includes('Simulated Packet:'));
    assert.ok(!mountNode.textContent.includes('NaN%'));
    assert.ok(!mountNode.textContent.includes('Infinity%'));

    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AICloudThreatShield, {
            currentUsername: 'cloud_dev',
            userRole: 'Developer',
            telemetrySource: { source: 'LOCAL_EXPRESS_SQLITE', verified: true },
            auditLogs: [
              null as any,
              { id: 900, status: 'ALLOWED', calculated_risk: NaN, requested_function: '/api/bad' } as any
            ]
          })
        )
      );
    });
    assert.ok(!mountNode.textContent.includes('NaN%'), 'Must never render NaN% in UI');
    assert.ok(!mountNode.textContent.includes('Infinity%'), 'Must never render Infinity% in UI');
    assert.ok(mountNode.textContent.includes('1 UNVERIFIED'), 'Malformed ALLOWED record must appear as UNVERIFIED');

    // Clear then reseed with lower ID (1 < 900) without unmounting -> Active Packet updates to reseeded node
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AICloudThreatShield, {
            currentUsername: 'cloud_dev',
            userRole: 'Developer',
            telemetrySource: { source: 'LOCAL_EXPRESS_SQLITE', verified: true },
            auditLogs: []
          })
        )
      );
    });
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(AICloudThreatShield, {
            currentUsername: 'cloud_dev',
            userRole: 'Developer',
            telemetrySource: { source: 'LOCAL_EXPRESS_SQLITE', verified: true },
            auditLogs: [
              {
                id: 1,
                timestamp: '2026-12-09T11:11:30Z',
                username: 'reseeded_dev',
                requested_function: '/api/reseeded-endpoint',
                calculated_risk: 14,
                status: 'ALLOWED',
                reason: 'Reseeded'
              }
            ]
          })
        )
      );
    });
    assert.ok(
      mountNode.textContent.includes('reseeded_dev') && mountNode.textContent.includes('/api/reseeded-endpoint'),
      'Mounted AICloudThreatShield must accept lower-ID reseed without remount'
    );

    // 4E. Verify DeveloperWorkbench forwards local telemetry source when opening AI Shield subtab
    await React.act(async () => {
      root.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(DeveloperWorkbench, {
            currentSession: {
              user: { id: 'u1', username: 'cloud_dev', password_hash: '•', role: 'Developer', base_risk_score: 10 },
              token: 'tok',
              loginTime: '11:00 AM',
              expiresInSeconds: 3600
            },
            rules: [],
            logs: [
              {
                id: 1,
                timestamp: '2026-12-09T11:12:00Z',
                username: 'cloud_dev',
                requested_function: 'viewSecurityLogs',
                calculated_risk: 10,
                status: 'ALLOWED',
                reason: 'Allowed'
              }
            ],
            onFireFunction: async () => {}
          })
        )
      );
    });
    const shieldTabBtn = doc.body.querySelectorAll('button').find((b) => b.textContent.includes('AI Threat Shield'));
    assert.ok(shieldTabBtn, 'DeveloperWorkbench AI Threat Shield subtab must exist');
    await React.act(async () => {
      shieldTabBtn!.click();
    });
    const wbSourceBadge = doc.getElementById('threat-shield-telemetry-source');
    assert.strictEqual(wbSourceBadge?.getAttribute('data-telemetry-source'), 'LOCAL_EXPRESS_SQLITE');

    await React.act(async () => {
      root.unmount();
    });
    doc.body.removeChild(mountNode);

    // Sanity check: App.tsx integrates explicit LOCAL_EXPRESS_SQLITE telemetrySource constants
    const appSource = fs.readFileSync(path.resolve(process.cwd(), 'src/App.tsx'), 'utf8');
    assert.ok(appSource.includes("source: 'LOCAL_EXPRESS_SQLITE'"));
    assert.ok(appSource.includes('telemetrySource={APP_OVERVIEW_TELEMETRY_SOURCE}'));
    assert.ok(appSource.includes('telemetrySource={APP_DEV_TELEMETRY_SOURCE}'));

    console.log('✔ PASS 4: Full UI DOM verification (source attribution, palettes, malformed guards, Play/Pause/Replay, unmount cleanup & DeveloperWorkbench)');

    // =========================================================================
    // TEST 5: Color-Blind Palette Consistency Across Readout Strip, Header Badges,
    // Non-Color Visual Signifiers, Light/Dark Theme Contrast, & Live Animation Switching
    // =========================================================================
    // 5A. Unit verification of palette badge/contrast classes and non-color glyph/shape mapping across light & dark themes
    for (const [presetKey, palette] of Object.entries(THREAT_SHIELD_PALETTES)) {
      for (const isLightTheme of [false, true]) {
        const allowPres = getThreatStatusPresentation(palette, 'ALLOWED', isLightTheme);
        const blockPres = getThreatStatusPresentation(palette, 'BLOCKED', isLightTheme);
        const unvPres = getThreatStatusPresentation(palette, 'UNVERIFIED', isLightTheme);

        assert.strictEqual(allowPres.glyph, '✓');
        assert.strictEqual(allowPres.shape, 'circle');
        assert.strictEqual(blockPres.glyph, '✕');
        assert.strictEqual(blockPres.shape, 'diamond');
        assert.strictEqual(unvPres.glyph, '!');
        assert.strictEqual(unvPres.shape, 'triangle');

        assert.notStrictEqual(allowPres.badgeClass, blockPres.badgeClass);
        assert.notStrictEqual(blockPres.badgeClass, unvPres.badgeClass);
        assert.ok(blockPres.badgeClass.includes('border-dashed'), `${presetKey} blocked badge must include non-color dashed border`);
        assert.ok(unvPres.badgeClass.includes('border-dotted'), `${presetKey} unverified badge must include non-color dotted border`);

        if (isLightTheme) {
          assert.ok(allowPres.badgeClass.includes('-900') || allowPres.badgeClass.includes('-950'), `${presetKey} light allowed text must use high-contrast dark ink`);
          assert.ok(blockPres.badgeClass.includes('-900') || blockPres.badgeClass.includes('-950'), `${presetKey} light blocked text must use high-contrast dark ink`);
        } else {
          assert.ok(allowPres.badgeClass.includes('-100') || allowPres.badgeClass.includes('-200') || allowPres.badgeClass.includes('-300'), `${presetKey} dark allowed text must use high-contrast light ink`);
        }

        if (presetKey === 'okabeIto' || presetKey === 'deuteranopia') {
          assert.ok(!allowPres.badgeClass.includes('emerald'), `${presetKey} allowed must not retain emerald classes`);
          assert.ok(!blockPres.badgeClass.includes('rose'), `${presetKey} blocked must not retain rose classes`);
          assert.ok(!unvPres.badgeClass.includes('amber'), `${presetKey} unverified must not retain amber classes`);
        }
        if (presetKey === 'highContrast') {
          assert.ok(allowPres.badgeClass.includes('border-2'), 'highContrast allowed must enforce 2px border');
          assert.ok(blockPres.badgeClass.includes('border-2'), 'highContrast blocked must enforce 2px border');
          assert.ok(unvPres.badgeClass.includes('border-2'), 'highContrast unverified must enforce 2px border');
        }
      }
    }

    // 5B. Live DOM mounting with ALLOWED, BLOCKED, and UNVERIFIED records + Theme toggle + live palette switching while active
    const setSelectValueForReact = async (selectEl: any, nextVal: string) => {
      await React.act(async () => {
        const setter = Object.getOwnPropertyDescriptor((globalThis as any).HTMLSelectElement.prototype, 'value')?.set;
        if (setter) setter.call(selectEl, nextVal);
        else selectEl.value = nextVal;
        selectEl.dispatchEvent(new (globalThis as any).Event('change', { bubbles: true, cancelable: true }));
      });
    };

    const a11yMount = doc.createElement('div');
    doc.body.appendChild(a11yMount);
    const a11yRoot = ReactDOMClient.createRoot(a11yMount as any);
    let setThemeExternal: ((mode: 'light' | 'dark') => void) | null = null;

    const ThemeHarness = ({ children }: { children?: unknown }) => {
      const { setTheme } = useTheme();
      setThemeExternal = setTheme;
      return React.createElement(React.Fragment, null, children);
    };

    const mixedAuditLogs = [
      {
        id: 401,
        timestamp: '2026-12-09T11:20:00Z',
        username: 'secops_admin',
        requested_function: '/api/system/overview',
        calculated_risk: 8,
        status: 'ALLOWED',
        reason: 'Verified'
      },
      {
        id: 402,
        timestamp: '2026-12-09T11:20:01Z',
        username: 'threat_actor',
        requested_function: '/api/purgeColdStorageBackups',
        calculated_risk: 96,
        status: 'BLOCKED',
        reason: 'RBAC Violation'
      },
      {
        id: 403,
        timestamp: '2026-12-09T11:20:02Z',
        username: 'corrupt_probe',
        requested_function: '/api/health',
        calculated_risk: NaN,
        status: 'ALLOWED',
        reason: 'Malformed Risk'
      }
    ] as any[];

    localStorage.setItem('zt_theme_preference', 'dark');
    await React.act(async () => {
      a11yRoot.render(
        React.createElement(
          ThemeProvider,
          null,
          React.createElement(
            ThemeHarness,
            null,
            React.createElement(AICloudThreatShield, {
              currentUsername: 'secops_admin',
              userRole: 'Admin',
              telemetrySource: { source: 'LOCAL_EXPRESS_SQLITE', verified: true, endpoint: '/api/system/overview' },
              auditLogs: mixedAuditLogs
            })
          )
        )
      );
    });

    const liveSvg = a11yMount.querySelector('#ai-cloud-threat-shield-svg');
    const livePaletteSelect = a11yMount
      .querySelectorAll('select')
      .find((el) => el.getAttribute('aria-label') === 'Threat shield color palette');
    assert.ok(liveSvg && livePaletteSelect, 'Live SVG and palette selector must render');
    assert.strictEqual(liveSvg!.getAttribute('data-palette'), 'standard');

    // Verify initial active D3 node renders with standard palette and non-color shape/glyph
    const initialNodes = a11yMount.querySelectorAll('.d3-request-node');
    assert.strictEqual(initialNodes.length, 1, 'Initial active loop should spawn exactly 1 D3 node cleanly');
    assert.strictEqual(initialNodes[0].getAttribute('data-palette'), 'standard');
    assert.strictEqual(initialNodes[0].getAttribute('data-shape'), 'circle');
    assert.strictEqual(initialNodes[0].getAttribute('data-glyph'), '✓');
    assert.strictEqual(initialNodes[0].querySelector('.d3-node-glyph')?.textContent, '✓');

    // Verify dark-mode standard readout & header stat pills
    const readoutBadgeStdDark = a11yMount.querySelector('[data-testid="threat-shield-readout-status"]');
    assert.ok(readoutBadgeStdDark?.className.includes('emerald'), 'Standard dark ALLOWED readout uses emerald');
    assert.ok(readoutBadgeStdDark?.textContent.includes('✓') && readoutBadgeStdDark?.textContent.includes('ALLOWED'));

    // Switch palette to okabeIto WHILE animations are actively running (!isFlowPaused)
    await setSelectValueForReact(livePaletteSelect, 'okabeIto');

    assert.strictEqual(liveSvg!.getAttribute('data-palette'), 'okabeIto');
    const readoutOkabeDark = a11yMount.querySelector('[data-testid="threat-shield-readout-status"]');
    const statAllowOkabeDark = a11yMount.querySelector('[data-testid="threat-shield-stat-allowed"]');
    const statBlockOkabeDark = a11yMount.querySelector('[data-testid="threat-shield-stat-blocked"]');
    const statUnvOkabeDark = a11yMount.querySelector('[data-testid="threat-shield-stat-unverified"]');
    const legendOkabe = a11yMount.querySelector('[data-testid="threat-shield-legend"]');

    assert.strictEqual(readoutOkabeDark?.getAttribute('data-palette'), 'okabeIto');
    assert.ok(
      readoutOkabeDark?.className.includes('bg-sky-500/20') &&
        !readoutOkabeDark?.className.includes('emerald') &&
        !readoutOkabeDark?.className.includes('rose'),
      'Okabe-Ito ALLOWED readout must switch to sky classes and never retain emerald/rose'
    );
    assert.ok(statAllowOkabeDark?.className.includes('sky') && !statAllowOkabeDark?.className.includes('emerald'));
    assert.ok(statBlockOkabeDark?.className.includes('orange') && statBlockOkabeDark?.className.includes('border-dashed') && !statBlockOkabeDark?.className.includes('rose'));
    assert.ok(statUnvOkabeDark?.className.includes('yellow') && statUnvOkabeDark?.className.includes('border-dotted') && !statUnvOkabeDark?.className.includes('amber'));
    assert.strictEqual(legendOkabe?.getAttribute('data-palette'), 'okabeIto');
    assert.ok(legendOkabe?.textContent.includes('✓') && legendOkabe?.textContent.includes('✕') && legendOkabe?.textContent.includes('!'));

    // Verify newly spawned D3 node while active switched cleanly to Okabe-Ito (#0072B2) without duplicating loop
    const okabeNodes = a11yMount.querySelectorAll('.d3-request-node');
    assert.strictEqual(okabeNodes.length, 1, 'Live palette switch must clean old D3 nodes and respawn 1 active node cleanly');
    assert.strictEqual(okabeNodes[0].getAttribute('data-palette'), 'okabeIto');
    assert.strictEqual(okabeNodes[0].querySelector('.d3-node-core')?.getAttribute('fill'), '#0072B2');

    // Click an active BLOCKED / UNVERIFIED transition via clicking node or inspect status readout when BLOCKED node spawns
    // Switch to deuteranopia & toggle theme to light mode while still animating!
    await setSelectValueForReact(livePaletteSelect, 'deuteranopia');
    await React.act(async () => {
      setThemeExternal!('light');
    });

    const readoutDeutLight = a11yMount.querySelector('[data-testid="threat-shield-readout-status"]');
    const statBlockDeutLight = a11yMount.querySelector('[data-testid="threat-shield-stat-blocked"]');
    assert.strictEqual(readoutDeutLight?.getAttribute('data-palette'), 'deuteranopia');
    assert.ok(
      readoutDeutLight?.className.includes('bg-blue-100') &&
        readoutDeutLight?.className.includes('text-blue-950') &&
        !readoutDeutLight?.className.includes('emerald'),
      'Light theme deuteranopia ALLOWED readout must use high-contrast blue-100 / blue-950 classes'
    );
    assert.ok(
      statBlockDeutLight?.className.includes('bg-orange-100') &&
        statBlockDeutLight?.className.includes('text-orange-950') &&
        statBlockDeutLight?.className.includes('border-dashed'),
      'Light theme deuteranopia BLOCKED stat pill must use orange-100 / orange-950 + dashed border'
    );

    // Wait one periodic interval (>980ms) while highContrast is active so BLOCKED diamond node spawns in live loop
    await setSelectValueForReact(livePaletteSelect, 'highContrast');
    await React.act(async () => {
      await new Promise((r) => setTimeout(r, 1080));
    });

    const hcNodes = a11yMount.querySelectorAll('.d3-request-node');
    assert.ok(hcNodes.length >= 1 && hcNodes.length <= 14, `Active highContrast node count must remain bounded (got ${hcNodes.length})`);
    assert.ok(hcNodes.every((n) => n.getAttribute('data-palette') === 'highContrast'), 'All active nodes after palette switch must carry highContrast palette');

    const blockedHcNode = hcNodes.find((n) => n.getAttribute('data-status') === 'BLOCKED');
    assert.ok(blockedHcNode, 'Periodic live loop must spawn BLOCKED telemetry node cleanly after palette switch');
    assert.strictEqual(blockedHcNode!.getAttribute('data-shape'), 'diamond');
    assert.strictEqual(blockedHcNode!.getAttribute('data-glyph'), '✕');
    assert.strictEqual(blockedHcNode!.querySelector('.d3-node-core')?.tagName, 'POLYGON', 'BLOCKED node must render diamond polygon shape');
    assert.strictEqual(blockedHcNode!.querySelector('.d3-node-core')?.getAttribute('fill'), '#e11d48');

    const readoutBlockedHcLight = a11yMount.querySelector('[data-testid="threat-shield-readout-status"]');
    assert.strictEqual(readoutBlockedHcLight?.getAttribute('data-status'), 'BLOCKED');
    assert.strictEqual(readoutBlockedHcLight?.getAttribute('data-shape'), 'diamond');
    assert.ok(readoutBlockedHcLight?.className.includes('bg-pink-100') && readoutBlockedHcLight?.className.includes('border-2') && readoutBlockedHcLight?.className.includes('border-dashed'));
    assert.ok(readoutBlockedHcLight?.textContent.includes('✕') && readoutBlockedHcLight?.textContent.includes('BLOCKED'));

    // Verify Pause still interrupts and removes all active nodes cleanly after multiple live palette transitions
    const pauseA11yBtn = a11yMount.querySelectorAll('button').find((b) => b.textContent.includes('Pause'));
    assert.ok(pauseA11yBtn);
    await React.act(async () => {
      pauseA11yBtn!.click();
    });
    assert.strictEqual(a11yMount.querySelectorAll('.d3-request-node').length, 0, 'Pause after palette switches must cleanly clear all D3 nodes');

    await React.act(async () => {
      a11yRoot.unmount();
    });
    doc.body.removeChild(a11yMount);
    localStorage.setItem('zt_theme_preference', 'dark');

    console.log('✔ PASS 5: Packet readout & legend palette sync, non-color glyphs/shapes, light/dark contrast classes, and active-animation palette switching verified');
    console.log('\n🎉 ALL D3 THREAT SHIELD REGRESSION TESTS PASSED (5/5)!\n');
  } finally {
    globalThis.fetch = originalFetch;
  }
}

runTests().catch((err) => {
  console.error('❌ D3 Threat Shield regression test failed:', err);
  process.exit(1);
});
