'use strict';
// Self-contained tests: scanner units + full HTTP flow on a temp data file.
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scan, redact } = require('./lib/scanner');

// scanner units
assert.equal(scan('clean report, sha256: ' + 'a'.repeat(64)).length, 0, 'hash line not flagged');
assert.ok(scan('Authorization: Bearer abcdefghijklmnopqrstuvwxyz').some(f => f.type === 'bearer-token'));
assert.ok(scan('key AKIAIOSFODNN7EXAMPLE here').some(f => f.type === 'aws-access-key'));
assert.ok(scan('-----BEGIN PRIVATE KEY-----').some(f => f.type === 'private-key-block'));
assert.ok(scan('password = hunter2hunter2').some(f => f.type === 'assigned-secret'));
assert.ok(scan('wallet private key: 0x' + 'b'.repeat(64)).some(f => f.type === 'hex-private-key'));
const leaky = 'api_key = "demo_live_key_1234567890"\nnormal line';
assert.equal(scan(redact(leaky)).length, 0, 'redacted text scans clean');
assert.ok(!redact(leaky).includes('demo_live_key'), 'secret value gone after redact');
assert.ok(!JSON.stringify(scan(leaky)).includes('demo_live_key_1234567890'), 'findings never carry the secret');
console.log('scanner units: ok');

process.env.BOUNTYVAULT_DATA = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bv-')), 'vault.json');
process.env.PORT = '0';
delete process.env.BOX_GATEWAY_BASE_URL;
const { server } = require('./server');

(async () => {
  await new Promise(r => server.listen(0, r));
  const base = 'http://127.0.0.1:' + server.address().port;
  const j = async (p, opts) => { const r = await fetch(base + p, opts); return { status: r.status, body: await r.json() }; };
  const post = (p, body) => j(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });

  let r = await j('/api/health'); assert.equal(r.body.ok, true);
  r = await j('/api/state');
  assert.ok(r.body.cases.length >= 3 && r.body.cases.every(c => c.demo), 'seed cases labeled demo');
  assert.equal(r.body.connector.mode, 'local-fallback', 'no connector locally, labeled fallback');

  // leaky evidence: share must be blocked
  r = await post('/api/evidence', { filename: 'poc.txt', content: 'token dump\napi_key = "demo_live_key_1234567890"' });
  assert.equal(r.status, 201); assert.equal(r.body.clean, false);
  assert.match(r.body.sha256, /^[0-9a-f]{64}$/);
  const leakyId = r.body.id;
  r = await post('/api/evidence/' + leakyId + '/share');
  assert.equal(r.status, 409, 'dirty share blocked');

  // redact, then share succeeds in labeled local fallback
  r = await post('/api/evidence/' + leakyId + '/redact');
  assert.equal(r.body.clean, true); assert.ok(!r.body.content.includes('demo_live_key'));
  const cleanId = r.body.id;
  r = await post('/api/evidence/' + cleanId + '/verify');
  assert.equal(r.body.matches, true, 'hash commitment verifies');
  r = await post('/api/evidence/' + cleanId + '/share');
  assert.equal(r.status, 200); assert.equal(r.body.shared.mode, 'local-fallback');

  // case flow
  r = await post('/api/cases', { title: 'Test finding', program: 'Test', severity: 'High', followUpDue: '2027-01-05' });
  assert.equal(r.status, 201);
  const caseId = r.body.id;
  r = await j('/api/cases/' + caseId, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: 'submitted', submittedAt: '2026-12-26' }) });
  assert.equal(r.body.status, 'submitted');

  // audit recorded the block and the share
  r = await j('/api/state');
  const actions = r.body.audit.map(a => a.action);
  for (const a of ['evidence.intake', 'share.blocked', 'evidence.redacted', 'evidence.shared', 'case.created']) assert.ok(actions.includes(a), 'audit has ' + a);

  server.close();
  console.log('http flow: ok');
  console.log('ALL TESTS PASSED');
})().catch(e => { console.error(e); process.exit(1); });
