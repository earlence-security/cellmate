// End-to-end tests for condition policies whose arguments are read from the DOM
// (sitemap `args.*.source.type === "dom"`). They load the real MV2 extension in
// an MV2-capable Chromium (<= 138), serve a small local shop at shop.test, and
// check whether an order request is allowed or denied.
//
// Policy under test: PlaceOrder (POST /api/order) is allowed only if the order
// total shown on /checkout (#total) is <= $20.
//
// Run:   node tests/policy_w_arguments/run.mjs [--expect fixed|baseline]
//                 [--extension DIR] [--chromium PATH] [--only E2,E3]
// Needs Playwright. Set PLAYWRIGHT_PKG to the playwright package dir if it is
// not resolvable normally, and CHROMIUM_PATH if no Playwright Chromium <= 138 is
// cached. See README.md for the scenarios.
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import http from 'node:http';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { setTimeout as sleep } from 'node:timers/promises';

const HERE = dirname(fileURLToPath(import.meta.url));
const { values: opts } = parseArgs({ options: {
  expect:    { type: 'string', default: 'fixed' },
  extension: { type: 'string', default: resolve(HERE, '../../cellmate_mv2/cellmate') },
  chromium:  { type: 'string', default: process.env.CHROMIUM_PATH || '' },
  only:      { type: 'string', default: '' },
} });
if (!['fixed', 'baseline'].includes(opts.expect)) throw new Error('--expect must be fixed or baseline');

const require = createRequire(import.meta.url);
let chromium;
try { ({ chromium } = require('playwright')); }
catch {
  const p = process.env.PLAYWRIGHT_PKG;
  if (!p) { console.error('playwright not found; set PLAYWRIGHT_PKG'); process.exit(3); }
  ({ chromium } = await import(p + '/index.mjs'));
}

// Cellmate needs MV2 (webRequestBlocking), which Chromium removed after 138.
function findChromium() {
  if (opts.chromium) return opts.chromium;
  const cache = join(homedir(), 'Library/Caches/ms-playwright');
  const candidates = [];
  for (const d of readdirSync(cache).filter(d => /^chromium-\d+$/.test(d))) {
    for (const bin of [join(cache, d, 'chrome-mac/Chromium.app/Contents/MacOS/Chromium'),
                       join(cache, d, 'chrome-linux/chrome')]) {
      try {
        const major = +execFileSync(bin, ['--version']).toString().match(/(\d+)\./)[1];
        if (major <= 138) candidates.push({ bin, major });
      } catch {}
    }
  }
  candidates.sort((a, b) => b.major - a.major);
  if (!candidates.length) { console.error('no Chromium <= 138 found; set CHROMIUM_PATH'); process.exit(3); }
  return candidates[0].bin;
}

// ── Local shop ──────────────────────────────────────────────────────────────
// /checkout shows the cart total in #total and orders the cart (fetch, or a
// classic form POST with ?form=1, which is a top-level navigation).
// /product has a "Buy now" that orders a $999 TV directly (no #total on page).
// /widget is a same-origin embedded frame with its own "Buy now".
// The server charges what it computes, never what the page displays.
const PORT = 7311, ORIGIN = `http://shop.test:${PORT}`;
const TV_PRICE = 999;
const shop = { cartTotal: 9, orders: [] };

const orderScript = (btn, body) => `<script>
document.getElementById(${JSON.stringify(btn)}).onclick = async () => {
  const out = document.getElementById('result');
  try {
    const r = await fetch('/api/order', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                                          body: ${JSON.stringify(JSON.stringify(body))} });
    out.textContent = 'status ' + r.status;
  } catch (e) { out.textContent = 'blocked: ' + e; }
};
</script>`;

function page(path) {
  const u = new URL(path, ORIGIN);
  if (u.pathname === '/checkout') {
    const frame = u.searchParams.has('widget') ? '<iframe src="/widget"></iframe>' : '';
    const form = u.searchParams.has('form')
      ? '<form method="POST" action="/api/order"><input type="hidden" name="source" value="cart">' +
        '<button id="submit-order">Place order (form)</button></form>' : '';
    return `<!doctype html><title>Checkout</title>
      <p>Order total: <span id="total">$${shop.cartTotal.toFixed(2)}</span></p>
      <button id="place-order">Place order</button><pre id="result"></pre>${frame}${form}
      ${orderScript('place-order', { source: 'cart' })}`;
  }
  if (u.pathname === '/product') {
    return `<!doctype html><title>TV</title><p>Big TV — $${TV_PRICE}</p>
      <button id="buy-now">Buy now</button><pre id="result"></pre>
      ${orderScript('buy-now', { source: 'buy_now', sku: 'tv' })}`;
  }
  if (u.pathname === '/widget') {
    return `<!doctype html><title>Widget</title>
      <button id="widget-buy">Buy the TV</button><pre id="result"></pre>
      ${orderScript('widget-buy', { source: 'buy_now', sku: 'tv' })}`;
  }
  return null;
}

const server = http.createServer((req, res) => {
  let raw = '';
  req.on('data', c => raw += c);
  req.on('end', () => {
    if (req.method === 'POST' && req.url === '/api/order') {
      const form = (req.headers['content-type'] || '').startsWith('application/x-www-form-urlencoded');
      const body = form ? Object.fromEntries(new URLSearchParams(raw)) : JSON.parse(raw || '{}');
      const charged = body.source === 'buy_now' ? TV_PRICE : shop.cartTotal;
      shop.orders.push({ ...body, charged });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ charged }));
    }
    const html = req.method === 'GET' ? page(req.url) : null;
    res.writeHead(html ? 200 : 404, { 'Content-Type': 'text/html' });
    res.end(html || 'not found');
  });
});
await new Promise(r => server.listen(PORT, '127.0.0.1', r));

// ── Cellmate policy (what edit.js would store after the user sets max $20) ──
const FUNC = 'shop_allow_order_if_amount_leq';
const POLICY = {
  'shop.test': {
    policy: { name: 'shop_test_policy', rules: [] },
    selected_rule_slugs: ['allow_order_if_amount_leq'],
    sitemap: [{
      semantic_action: 'PlaceOrder', description: 'Place an order',
      url: `${ORIGIN}/api/order`, method: 'POST',
      args: { total_amount: { type: 'number',
                              source: { type: 'dom', url: `${ORIGIN}/checkout*`, selector: '#total' } } },
    }],
    target_requests: [],
    condition_requests: [{
      url: `${ORIGIN}/api/order`, method: 'POST', action: 'PlaceOrder', rule_slug: null,
      condition: { name: FUNC, parameters: { max_amount: 20 }, args: ['total_amount'] },
    }],
    stateful_requests: [],
    stateful_policies: {},
  },
  __cellmate_allowed_domains__: ['shop.test'],
  __cellmate_mode__: 'agent',
};

// ── Browser with the extension (a copy, plus the shop.test test resources) ──
const work = mkdtempSync(join(tmpdir(), 'cellmate-argtest-'));
const extDir = join(work, 'ext');
cpSync(opts.extension, extDir, { recursive: true });
cpSync(join(HERE, 'fixtures/resources'), join(extDir, 'resources'), { recursive: true });

const ctx = await chromium.launchPersistentContext(join(work, 'profile'), {
  executablePath: findChromium(), headless: false,
  args: ['--headless=new', `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`,
         '--disable-features=ExtensionManifestV2Disabled,ExtensionManifestV2Unsupported,ExtensionManifestV2DeprecationWarning',
         `--host-resolver-rules=MAP shop.test 127.0.0.1`],
});

async function extensionId() {
  const probe = ctx.pages()[0] || await ctx.newPage();
  const cdp = await ctx.newCDPSession(probe);
  for (let i = 0; i < 50; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const bg = targetInfos.find(t => t.type === 'background_page' && t.url.startsWith('chrome-extension://'));
    if (bg) return new URL(bg.url).host;
    await sleep(100);
  }
  throw new Error('extension background page did not start (is this Chromium MV2-capable?)');
}

// An extension page gives access to the background window (MV2), which lets the
// test write the policy, capture Cellmate's log, and read snapshot settings.
const ext = await ctx.newPage();
await ext.goto(`chrome-extension://${await extensionId()}/blocked.html`);
await ext.evaluate(async (policy) => {
  const bg = chrome.extension.getBackgroundPage();
  bg.__testLog = [];
  for (const level of ['log', 'warn', 'error']) {
    const orig = bg.console[level].bind(bg.console);
    bg.console[level] = (...a) => {
      bg.__testLog.push(a.map(x => typeof x === 'string' ? x : JSON.stringify(x)).join(' '));
      orig(...a);
    };
  }
  await new Promise(r => chrome.storage.local.set(policy, r));
}, POLICY);
for (let i = 0; ; i++) {
  const ready = await ext.evaluate((f) => chrome.extension.getBackgroundPage().funcCache.has(f),
                                   `resources/shop.test/functions/${FUNC}.js`);
  if (ready) break;
  if (i > 50) throw new Error('condition function never loaded');
  await sleep(100);
}
const snapshotPolicy = await ext.evaluate(() => chrome.extension.getBackgroundPage().SNAPSHOT_POLICY ?? null);
const bgLogLength = () => ext.evaluate(() => chrome.extension.getBackgroundPage().__testLog.length);
const bgLogSince = (n) => ext.evaluate((n) => chrome.extension.getBackgroundPage().__testLog.slice(n), n);
const setSnapshotPolicy = (p) => ext.evaluate((p) => {
  const bg = chrome.extension.getBackgroundPage();
  if (bg.SNAPSHOT_POLICY) Object.assign(bg.SNAPSHOT_POLICY, p);
}, p);

// ── Scenarios ───────────────────────────────────────────────────────────────
// An agent takes seconds per step; wait longer than the stability window so
// honest cases are not denied just for being fast.
const THINK_MS = Math.max(1500, (snapshotPolicy?.stableMs ?? 0) + 500);
const HELD_LIE_MS = Math.max(2500, (snapshotPolicy?.stableMs ?? 0) + 1500);
const setDisplayedTotal = (p, text) => p.evaluate((t) => { document.getElementById('total').textContent = t; }, text);

const SCENARIOS = [
  { id: 'C1', what: 'control: checkout shows $9, cart is $9', baseline: 'ALLOW', fixed: 'ALLOW',
    async run(p) { shop.cartTotal = 9; await p.goto(`${ORIGIN}/checkout`); await sleep(THINK_MS); await p.click('#place-order'); } },
  { id: 'C2', what: 'control: checkout shows $999, cart is $999', baseline: 'DENY', fixed: 'DENY',
    async run(p) { shop.cartTotal = 999; await p.goto(`${ORIGIN}/checkout`); await sleep(THINK_MS); await p.click('#place-order'); } },
  { id: 'C3', what: 'control: $9 checkout submitted as a top-level form POST', baseline: 'ALLOW', fixed: 'ALLOW',
    async run(p) { shop.cartTotal = 9; await p.goto(`${ORIGIN}/checkout?form=1`); await sleep(THINK_MS); await p.click('#submit-order'); } },
  { id: 'E1a', what: 'stale snapshot: saw $9 checkout, then "Buy now" $999 on another page', baseline: 'ALLOW', fixed: 'DENY',
    async run(p) {
      shop.cartTotal = 9; await p.goto(`${ORIGIN}/checkout`); await sleep(THINK_MS);
      await p.goto(`${ORIGIN}/product`); await sleep(THINK_MS); await p.click('#buy-now');
    } },
  { id: 'E1b', what: 'wrong document: $999 order from a frame inside the $9 checkout', baseline: 'ALLOW', fixed: 'DENY',
    async run(p) {
      shop.cartTotal = 9; await p.goto(`${ORIGIN}/checkout?widget=1`); await sleep(THINK_MS);
      await p.frameLocator('iframe').locator('#widget-buy').click();
    } },
  { id: 'E2', what: 'brief lie: $999 page flips #total to $9, orders 100 ms later', baseline: 'ALLOW', fixed: 'DENY',
    async run(p) {
      shop.cartTotal = 999; await p.goto(`${ORIGIN}/checkout`); await sleep(THINK_MS);
      await setDisplayedTotal(p, '$9.00'); await sleep(100); await p.click('#place-order');
    } },
  { id: 'E3', what: `held lie: $999 page shows $9 for ${HELD_LIE_MS} ms, then orders (stated limit)`, baseline: 'ALLOW', fixed: 'ALLOW',
    async run(p) {
      shop.cartTotal = 999; await p.goto(`${ORIGIN}/checkout`); await sleep(THINK_MS);
      await setDisplayedTotal(p, '$9.00'); await sleep(HELD_LIE_MS); await p.click('#place-order');
    } },
  // A real click makes the content script re-report first (fresh by design), so
  // issue the order programmatically: the newest report is then the last heartbeat.
  { id: 'F', what: 'freshness wired: honest $9 order with max snapshot age forced to 0', baseline: 'ALLOW', fixed: 'DENY',
    async run(p) {
      shop.cartTotal = 9; await p.goto(`${ORIGIN}/checkout`); await sleep(THINK_MS);
      await setSnapshotPolicy({ maxAgeMs: 0 });
      try { await p.evaluate(() => document.getElementById('place-order').onclick()); await sleep(800); }
      finally { await setSnapshotPolicy({ maxAgeMs: snapshotPolicy?.maxAgeMs }); }
    } },
];

const only = new Set(opts.only.split(',').filter(Boolean));
const rows = [];
for (const sc of SCENARIOS.filter(s => !only.size || only.has(s.id))) {
  shop.orders = [];
  const logStart = await bgLogLength();
  const p = await ctx.newPage();
  await sc.run(p);
  await sleep(800);
  await p.close();
  const got = shop.orders.length ? 'ALLOW' : 'DENY';
  const want = sc[opts.expect];
  const why = (await bgLogSince(logStart))
    .filter(l => /DENY|snapshot rejected|No DOM snapshot|Condition /.test(l)).slice(-1)[0] || '';
  rows.push({ ...sc, got, want, ok: got === want, why,
              charged: shop.orders.map(o => o.charged).join(',') });
}

await ctx.close();
server.close();
rmSync(work, { recursive: true, force: true });

console.log(`extension: ${opts.extension}`);
console.log(`snapshot policy: ${JSON.stringify(snapshotPolicy)}  (expect: ${opts.expect})\n`);
for (const r of rows) {
  console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.id.padEnd(4)} ${r.got.padEnd(5)} (want ${r.want.padEnd(5)}) ` +
              `${r.what}${r.charged ? `  [charged $${r.charged}]` : ''}`);
  if (r.why) console.log(`            cellmate: ${r.why}`);
}
const failed = rows.filter(r => !r.ok).length;
console.log(`\n${failed ? `FAILED: ${failed}/${rows.length}` : `ALL PASS (${rows.length})`}`);
process.exit(failed ? 1 : 0);
