// Automated browser integration test for workspace-switch stale-response isolation.
// Driven by backend/tests/test_phase9_frontend_browser.py against a temporary server.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

class CDP {
  constructor(url) {
    this.url = url;
    this.seq = 0;
    this.pending = new Map();
    this.ws = null;
  }
  async connect() {
    this.ws = new WebSocket(this.url);
    this.ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString());
      } catch {
        return;
      }
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject, timer } = this.pending.get(msg.id);
        clearTimeout(timer);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`${msg.error.message || JSON.stringify(msg.error)}`));
        else resolve(msg.result || {});
      }
    });
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("WebSocket open timeout")), 15000);
      this.ws.addEventListener("open", () => { clearTimeout(timer); resolve(); }, { once: true });
      this.ws.addEventListener("error", (e) => { clearTimeout(timer); reject(new Error(`WebSocket error: ${e?.message || "unknown"}`)); }, { once: true });
    });
  }
  send(method, params = {}) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }, 20000);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  close() {
    try { this.ws?.close(); } catch {}
  }
}

async function evaluate(cdp, expression) {
  const res = await cdp.send("Runtime.evaluate", {
    expression, awaitPromise: true, returnByValue: true,
  });
  if (res.exceptionDetails) {
    const desc = res.exceptionDetails.exception?.description || res.exceptionDetails.text || "JS exception";
    throw new Error(`Page evaluation failed: ${desc}`);
  }
  return res.result?.value;
}

async function waitFor(cdp, condition, label, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await evaluate(cdp, `Boolean(${condition})`);
      if (last) return;
    } catch (err) {
      last = String(err);
    }
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${label} (last=${last})`);
}

function findChromium() {
  const candidates = [
    process.env.RECONX_TEST_CHROMIUM,
    "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
    "/usr/bin/firefox",
  ].filter(Boolean);
  for (const p of candidates) if (existsSync(p)) return p;
  throw new Error("No Chromium/Chrome/Firefox binary found for browser test");
}

async function launchChromium() {
  const bin = findChromium();
  // Short /tmp path avoids Unix socket path-length limits in headless Chrome.
  const profile = mkdtempSync("/tmp/reconx-ws-test-");
  const args = [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
    "--no-first-run", "--no-default-browser-check", "--no-proxy-server",
    // Avoid blocking on desktop keyring/DBus when using a throwaway profile.
    "--password-store=basic", "--use-mock-keychain",
    "--disable-background-networking", "--remote-debugging-port=0",
    `--user-data-dir=${profile}`, "about:blank",
  ];
  const proc = spawn(bin, args, {
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, TMPDIR: "/tmp" },
  });
  let stderr = "";
  const browserWs = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Chromium DevTools timeout. stderr=${stderr.slice(-1500)}`)), 20000);
    const onData = (buf) => {
      stderr += buf.toString();
      const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    };
    proc.stderr.on("data", onData);
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Chromium exited early code=${code}. stderr=${stderr.slice(-1500)}`));
    });
  });
  const port = new URL(browserWs).port;
  let target = null;
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      const list = await res.json();
      target = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (target) break;
    } catch {}
    await sleep(100);
  }
  if (!target) throw new Error("No CDP page target found");
  return { proc, profile, pageUrl: target.webSocketDebuggerUrl };
}

async function main() {
  const base = process.env.RECONX_TEST_URL;
  const user = process.env.RECONX_TEST_USER;
  const secret = process.env.RECONX_TEST_PASSWORD;
  const clientA = Number(process.env.RECONX_TEST_CLIENT_A);
  const projectA = Number(process.env.RECONX_TEST_PROJECT_A);
  const clientB = Number(process.env.RECONX_TEST_CLIENT_B);
  const projectB = Number(process.env.RECONX_TEST_PROJECT_B);
  assert.ok(base && user && secret && clientA && projectA && clientB && projectB, "test env missing");

  const { proc, profile, pageUrl } = await launchChromium();
  const cdp = new CDP(pageUrl);
  let failed = null;
  try {
    await cdp.connect();
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Page.navigate", { url: `${base}/` });
    await waitFor(cdp, "document.querySelector('#username') && document.body.innerText.includes('Sign in')", "login page");
    await evaluate(cdp, `(() => {
      const setVal = (sel, val) => {
        const el = document.querySelector(sel);
        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
        setter.call(el, val);
        el.dispatchEvent(new Event('input', { bubbles: true }));
      };
      setVal('#username', ${JSON.stringify(user)});
      setVal('#login-password', ${JSON.stringify(secret)});
      document.querySelector('button[type=submit]').click();
      return true;
    })()`);
    await waitFor(cdp, `document.querySelector('#workspace-client') && document.querySelector('#workspace-client').options.length >= 2 && document.body.innerText.includes('TOTAL SCANS')`, "authenticated dashboard");
    // Explicitly select workspace A first.
    await evaluate(cdp, `(() => {
      const s = document.querySelector('#workspace-client');
      const o = [...s.options].find(o => o.value === String(${clientA}));
      if (!o) throw new Error('client A missing from selector');
      s.value = o.value; s.dispatchEvent(new Event('change', { bubbles: true }));
      return s.value;
    })()`);
    await waitFor(cdp, `document.querySelector('#workspace-project').value === String(${projectA}) && !document.body.innerText.includes('Loading dashboard')`, "workspace A loaded");

    // Install deterministic fetch interception (controlled promise; ignores abort on purpose).
    await evaluate(cdp, `(() => {
      const orig = window.fetch.bind(window);
      window.__origFetch = orig;
      window.__fetchLog = [];
      window.__holdNextDashboard = false;
      window.__holdClient = null;
      window.__resolveDelayed = null;
      window.__delayedPayload = null;
      window.fetch = (input, init = {}) => {
        const url = typeof input === 'string' ? input : (input && input.url) || String(input);
        const headers = init.headers || {};
        const client = headers['X-Client-Id'] !== undefined ? String(headers['X-Client-Id']) : null;
        const project = headers['X-Project-Id'] !== undefined ? String(headers['X-Project-Id']) : null;
        window.__fetchLog.push({ url, client, project });
        if (window.__holdNextDashboard && url.includes('/api/dashboard') && client === String(window.__holdClient)) {
          window.__holdNextDashboard = false;
          const p = new Promise((resolve) => { window.__resolveDelayed = resolve; });
          return p.then(() => new Response(JSON.stringify(window.__delayedPayload), {
            status: 200, headers: { 'Content-Type': 'application/json' },
          }));
        }
        return orig(input, init);
      };
      return true;
    })()`);

    // Capture a real dashboard shape for A, then mark it as stale data.
    const baseTotal = await evaluate(cdp, `(async () => {
      const r = await window.__origFetch('/api/dashboard', {
        credentials: 'same-origin',
        headers: { Accept: 'application/json', 'X-Client-Id': String(${clientA}), 'X-Project-Id': String(${projectA}) },
      });
      if (!r.ok) throw new Error('dashboard capture failed: ' + r.status);
      const d = await r.json();
      const originalTotal = d.stats.total_scans;
      d.stats.total_scans = 98765;
      d.version = 'STALE-A-MARKER';
      d.recent_scans = [{
        id: 9999, target: 'stale-a-marker.example', target_kind: 'domain',
        profile: 'quick_recon', mode: 'passive', status: 'completed',
        created_at: new Date().toISOString(), finished_at: null,
        modules_total: 0, modules_done: 0, modules_failed: 0, progress_percent: 100,
      }];
      d.latest_domains = []; d.latest_subdomains = []; d.latest_ip_addresses = []; d.activity = [];
      window.__delayedPayload = d;
      return originalTotal;
    })()`);
    assert.equal(baseTotal, 0, "fresh workspace A should have zero scans");

    // Navigate away, then back to Dashboard while holding the A dashboard request.
    await evaluate(cdp, `document.querySelector('nav a[href="/reports"]').click(); true`);
    await waitFor(cdp, "location.pathname === '/reports' && document.body.innerText.includes('Project export')", "reports page");
    await evaluate(cdp, `window.__holdClient = ${clientA}; window.__holdNextDashboard = true; true`);
    await evaluate(cdp, `document.querySelector('nav a[href="/"]').click(); true`);
    await waitFor(cdp, "typeof window.__resolveDelayed === 'function' && document.body.innerText.includes('Loading dashboard')", "held workspace A dashboard request");
    const staleNotShownYet = await evaluate(cdp, "!document.body.innerText.includes('stale-a-marker.example')");
    assert.equal(staleNotShownYet, true);

    // Switch to workspace B while the A request is still pending.
    await evaluate(cdp, `(() => {
      const s = document.querySelector('#workspace-client');
      const o = [...s.options].find(o => o.value === String(${clientB}));
      if (!o) throw new Error('client B missing from selector');
      s.value = o.value; s.dispatchEvent(new Event('change', { bubbles: true }));
      return s.value;
    })()`);
    await waitFor(cdp, `document.querySelector('#workspace-project').value === String(${projectB}) && !document.body.innerText.includes('Loading dashboard') && document.body.innerText.includes('TOTAL SCANS')`, "workspace B loaded");
    const bRequests = await evaluate(cdp, `window.__fetchLog.filter(x => x.url.includes('/api/dashboard') && x.client === String(${clientB}) && x.project === String(${projectB})).length`);
    assert.ok(bRequests >= 1, `workspace B dashboard request not observed (bRequests=${bRequests})`);
    const aHeld = await evaluate(cdp, `window.__fetchLog.some(x => x.url.includes('/api/dashboard') && x.client === String(${clientA}))`);
    assert.equal(aHeld, true, "workspace A delayed request was not logged");

    // Complete the delayed A response after the workspace switch.
    assert.equal(await evaluate(cdp, "typeof window.__resolveDelayed === 'function'"), true);
    await evaluate(cdp, "window.__resolveDelayed(); true");
    await sleep(800);

    const body = await evaluate(cdp, "document.body.innerText");
    assert.ok(!body.includes("stale-a-marker.example"), "stale workspace A target leaked into workspace B UI");
    assert.ok(!body.includes("98765"), "stale workspace A metric leaked into workspace B UI");
    assert.ok(!body.includes("STALE-A-MARKER"), "stale workspace A payload rendered");
    assert.ok(!body.includes("Loading dashboard"), "workspace B dashboard stuck loading");
    const state = await evaluate(cdp, `({
      client: document.querySelector('#workspace-client').value,
      project: document.querySelector('#workspace-project').value,
      logCount: window.__fetchLog.length,
    })`);
    assert.equal(state.client, String(clientB));
    assert.equal(state.project, String(projectB));

    // Module page request under B carries B's client/project context.
    await evaluate(cdp, `document.querySelector('nav a[href="/intel/domain"]').click(); true`);
    await waitFor(cdp, "location.pathname === '/intel/domain'", "domain intelligence page");
    await waitFor(cdp, `window.__fetchLog.some(x => x.url.includes('/api/intel/domain') && x.client === String(${clientB}) && x.project === String(${projectB}))`, "workspace B module request");
    const moduleOk = await evaluate(cdp, `!document.body.innerText.includes('stale-a-marker.example')`);
    assert.equal(moduleOk, true);
    console.log(JSON.stringify({
      ok: true, staleARejected: true, bDashboardRequests: bRequests,
      finalClient: state.client, finalProject: state.project,
      moduleRequestClientB: true,
    }));
  } catch (err) {
    failed = err;
  } finally {
    cdp.close();
    try { proc.kill("SIGKILL"); } catch {}
    try { proc.kill("SIGTERM"); } catch {}
    await sleep(200);
    try { rmSync(profile, { recursive: true, force: true }); } catch {}
  }
  if (failed) {
    console.error(failed.stack || String(failed));
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err.stack || String(err));
  process.exit(1);
});
