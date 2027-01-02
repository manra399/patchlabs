// Every public form: an error beside it must go away when the form is edited (site.js).
//   node tools/qa/form-errors.mjs [base] [screenshot-dir]     base defaults to http://localhost:9137 (tools/e2e/stack.sh up)
// Sends nothing: it writes a test message into each form's .err, edits a field and reads the .err back.
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const BASE = process.argv[2] || 'http://localhost:9137', SHOTS = process.argv[3];
const PAGES = ['/', '/pricing', '/how-it-works', '/integrations', '/about', '/changelog', '/sample-report', '/early-access', '/leaking-now', '/proof', '/app/login',
  ...['rls-check', 'key-check', 'headers-check', 'vite-check', 'model-shutdown-check', 'edge-function-check', 'firebase-rules-check', 'chat-render-check', 'ai-view-check'].map(t => '/tools/' + t)];
const sleep = ms => new Promise(r => setTimeout(r, ms));
const port = 9900 + Math.floor(Math.random() * 90);
const chrome = spawn('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ['--headless=new', `--remote-debugging-port=${port}`, '--no-first-run', `--user-data-dir=${mkdtempSync(join(tmpdir(), 'plfe-'))}`, 'about:blank'], { stdio: 'ignore' });
let tab;
for (let i = 0; i < 40 && !tab; i++) { await sleep(250); try { tab = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === 'page'); } catch {} }
const ws = new WebSocket(tab.webSocketDebuggerUrl); await new Promise(r => ws.addEventListener('open', r));
let id = 0; const wait = new Map();
ws.addEventListener('message', e => { const m = JSON.parse(e.data); if (wait.has(m.id)) { wait.get(m.id)(m.result); wait.delete(m.id); } });
const cdp = (method, params = {}) => new Promise(r => { wait.set(++id, r); ws.send(JSON.stringify({ id, method, params })); });
const ev = async x => (await cdp('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true })).result.value;

let bad = 0, forms = 0;
for (const path of PAGES) {
  await cdp('Page.navigate', { url: BASE + path }); await sleep(1500);
  const r = await ev(`[...document.forms].map(f => {
    const inside = [...f.querySelectorAll('.err[role="alert"]')];
    const errs = inside.length ? inside : [...f.parentNode.children].filter(c => c.matches('.err[role="alert"]'));
    const field = f.querySelector('input:not([type=checkbox]):not([type=hidden]), textarea');
    if (!errs.length || !field) return null;
    errs.forEach(x => { x.textContent = 'test error'; });
    field.dispatchEvent(new Event('input', { bubbles: true }));
    return { form: f.id || field.id || field.name, left: errs.filter(x => x.textContent).length };
  }).filter(Boolean)`);
  const left = (r || []).filter(x => x.left);
  forms += (r || []).length;
  if (!r || !r.length || left.length) bad++;
  console.log(`${!r || !r.length ? 'NO FORM' : left.length ? 'FAIL' : 'PASS'}  ${path}  ${(r || []).map(x => x.form).join(', ')}`);
}
if (SHOTS) for (const [name, path, w, dark] of [['changelog-1400', '/changelog', 1400, false], ['changelog-390-dark', '/changelog', 390, true]]) {
  await cdp('Emulation.setDeviceMetricsOverride', { width: w, height: 1000, deviceScaleFactor: 1, mobile: w < 700 });
  await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }] });
  await cdp('Page.navigate', { url: BASE + path }); await sleep(1200);
  await ev(`document.documentElement.style.scrollBehavior = 'auto'; document.getElementById('jan-02').scrollIntoView(); window.scrollBy(0, -90)`); await sleep(500);
  writeFileSync(join(SHOTS, name + '.png'), Buffer.from((await cdp('Page.captureScreenshot', { format: 'png' })).data, 'base64'));
}
console.log(`${forms} forms on ${PAGES.length} pages, ${bad} pages with a problem`);
ws.close(); chrome.kill(); process.exit(bad ? 1 : 0);
