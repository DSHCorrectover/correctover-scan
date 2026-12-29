#!/usr/bin/env node
// v3.8.0 self-contained release gate (replaces lost 3.7.0 test.js).
// M13 discipline: negative cases included — a bypass must FAIL these checks.
const { execFileSync } = require('child_process');
const fs = require('fs');
const assert = require('assert');
let pass = 0, fail = 0;
function runExpect2(argv) {
  // --deep exits 2 on the 402 path by design; capture stdout either way.
  try { return execFileSync('node', [require('path').join(__dirname, 'index.js'), ...argv], { encoding: 'utf8', timeout: 40000 }); }
  catch (e) { return String((e.stdout || '') + (e.stderr || '')); }
}
function run(name, fn) {
  try { fn(); console.log('PASS', name); pass++; }
  catch (e) { console.error('FAIL', name, '-', String(e.message).slice(0, 160)); fail++; }
}
run('version constant matches package.json (no VERSION drift)', () => {
  const src = fs.readFileSync('index.js', 'utf8');
  const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  const m = src.match(/const VERSION = '([^']+)'/);
  assert(m && m[1] === pkg.version, `VERSION '${m && m[1]}' != package.json '${pkg.version}'`);
});
run('--deep without arg errors out (exit 1)', () => {
  let code = 0, out = '';
  try { execFileSync('node', [require('path').join(__dirname, 'index.js'), '--deep'], { stdio: 'pipe' }); }
  catch (e) { code = e.status; out = String(e.stderr || ''); }
  assert.strictEqual(code, 1);
  assert(out.includes('requires a target url'));
});
run('--deep returns 402 quote with pay_to (mutation: forged pay_to must not appear)', () => {
  const out = runExpect2(['--deep', 'https://mcp.deepwiki.com/mcp']);
  assert(out.includes('"pay_to"') && out.includes('price_usdc'));
  assert(!out.includes('0x0000000000000000000000000000000000000000'), 'zero-address must never appear');
});
run('forged X-PAYMENT is rejected (still 402, no verdict)', () => {
  const fake = Buffer.from('{"fake":"proof"}').toString('base64');
  const out = runExpect2(['--deep', 'https://mcp.deepwiki.com/mcp', '--x402-pay', fake]);
  assert(out.includes('payment required') || out.includes('Payment Required'));
  assert(!out.toLowerCase().includes('verdict (payment accepted)'), 'forged proof must NOT yield a verdict');
});
run('CTA line present in report footer', () => {
  const src = require('fs').readFileSync(require('path').join(__dirname, 'index.js'), 'utf8');
  assert(src.includes('npx correctover-scan --deep'));
});
process.exit(fail > 0 ? 1 : 0);
