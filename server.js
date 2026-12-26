'use strict';
// BountyVault: personal disclosure agent for a security researcher.
// Runs on a Fly Sprite, stores evidence in Box through the Sprites
// connector gateway (the Box token never enters this machine).
// Zero dependencies. Node >= 18 (global fetch, FormData).
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { scan, redact } = require('./lib/scanner');
const box = require('./lib/box');

const PORT = Number(process.env.PORT || 8080);
const DATA_FILE = process.env.BOUNTYVAULT_DATA || path.join(__dirname, 'data', 'vault.json');
const sha256 = s => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const id = p => p + '_' + crypto.randomBytes(6).toString('hex');
const now = () => new Date().toISOString();

function seed() {
  const demoReport = [
    'DEMO DATA - not a real finding.',
    'Title: Stale signer signatures revive after removal and re-add (demo)',
    'Summary: removing a signer and re-adding the same address revives old',
    'off-chain approvals because the nonce is keyed by address, not by epoch.',
    'Reproduced 6/6 on a local fork. No mainnet funds touched.',
  ].join('\n');
  const leaky = [
    'DEMO DATA - deliberately leaky draft, to show the scanner blocking a share.',
    'PoC transcript excerpt:',
    'Authorization: Bearer demoTokenValue1234567890abcdef',
    'api_key = "demo_live_key_1234567890"',
    'Cookie: session=demoSessionValue123456; Path=/',
  ].join('\n');
  const today = new Date(); const d = n => new Date(today.getTime() + n * 864e5).toISOString().slice(0, 10);
  return {
    cases: [
      { id: 'case_demo1', demo: true, title: 'SmartVault stale signatures (demo)', program: 'Demo program', severity: 'High', status: 'submitted', submittedAt: d(-6), followUpDue: d(1), embargoAt: d(84), createdAt: now() },
      { id: 'case_demo2', demo: true, title: 'TradingVault share price moves on exit (demo)', program: 'Demo program', severity: 'High', status: 'awaiting-reply', submittedAt: d(-9), followUpDue: d(-2), embargoAt: d(81), createdAt: now() },
      { id: 'case_demo3', demo: true, title: 'Registry metadata not bound to token (demo)', program: 'Demo audit contest', severity: 'Medium', status: 'draft', submittedAt: null, followUpDue: d(3), embargoAt: null, createdAt: now() },
    ],
    evidence: [
      { id: 'ev_demo1', demo: true, caseId: 'case_demo1', title: 'report.md (demo)', filename: 'demo-report.md', content: demoReport, sha256: sha256(demoReport), findings: scan(demoReport), shared: null, createdAt: now() },
      { id: 'ev_demo2', demo: true, caseId: 'case_demo2', title: 'poc-transcript.txt (demo, leaky)', filename: 'demo-poc-transcript.txt', content: leaky, sha256: sha256(leaky), findings: scan(leaky), shared: null, createdAt: now() },
    ],
    audit: [{ id: id('aud'), at: now(), action: 'vault.seeded', detail: 'Demo seed data loaded and labeled demo. Delete data/vault.json to start empty.' }],
  };
}
function load() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch { const s = seed(); save(s); return s; }
}
function save(db) { fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true }); fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); }
let db = load();
function audit(action, detail) { db.audit.unshift({ id: id('aud'), at: now(), action, detail }); db.audit = db.audit.slice(0, 500); }

function send(res, code, body, type = 'application/json') {
  const buf = type === 'application/json' ? JSON.stringify(body) : body;
  res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff' });
  res.end(buf);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = ''; req.on('data', c => { data += c; if (data.length > 2_000_000) reject(new Error('body too large')); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('invalid JSON')); } });
    req.on('error', reject);
  });
}
const publicEvidence = e => ({ ...e, clean: e.findings.length === 0 });

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
      return send(res, 200, fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8'), 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/api/health') return send(res, 200, { ok: true, app: 'bountyvault', at: now() });
    if (req.method === 'GET' && p === '/api/state') {
      return send(res, 200, { cases: db.cases, evidence: db.evidence.map(publicEvidence), audit: db.audit.slice(0, 60), connector: await box.status() });
    }
    if (req.method === 'GET' && p === '/api/connector') return send(res, 200, await box.status());
    if (req.method === 'GET' && p === '/api/box/list') return send(res, 200, await box.listRoot());

    if (req.method === 'POST' && p === '/api/cases') {
      const b = await readBody(req);
      if (!b.title) return send(res, 400, { error: 'title required' });
      const c = { id: id('case'), demo: false, title: String(b.title).slice(0, 200), program: String(b.program || '').slice(0, 120), severity: b.severity || 'Medium', status: b.status || 'draft', submittedAt: b.submittedAt || null, followUpDue: b.followUpDue || null, embargoAt: b.embargoAt || null, createdAt: now() };
      db.cases.unshift(c); audit('case.created', c.title); save(db);
      return send(res, 201, c);
    }
    const casePatch = p.match(/^\/api\/cases\/([\w-]+)$/);
    if (req.method === 'PATCH' && casePatch) {
      const c = db.cases.find(x => x.id === casePatch[1]);
      if (!c) return send(res, 404, { error: 'case not found' });
      const b = await readBody(req);
      for (const k of ['status', 'submittedAt', 'followUpDue', 'embargoAt', 'severity', 'program', 'title']) if (k in b) c[k] = b[k];
      audit('case.updated', c.title + ' -> ' + c.status); save(db);
      return send(res, 200, c);
    }

    if (req.method === 'POST' && p === '/api/evidence') {
      const b = await readBody(req);
      if (!b.content) return send(res, 400, { error: 'content required' });
      const content = String(b.content);
      const e = { id: id('ev'), demo: false, caseId: b.caseId || null, title: String(b.title || b.filename || 'evidence.txt').slice(0, 200), filename: String(b.filename || 'evidence.txt').replace(/[^\w.\- ]/g, '_').slice(0, 120), content, sha256: sha256(content), findings: scan(content), shared: null, createdAt: now() };
      db.evidence.unshift(e);
      audit('evidence.intake', e.filename + ' sha256=' + e.sha256.slice(0, 16) + '… findings=' + e.findings.length);
      save(db);
      return send(res, 201, publicEvidence(e));
    }
    const evAction = p.match(/^\/api\/evidence\/([\w-]+)\/(redact|share|verify)$/);
    if (req.method === 'POST' && evAction) {
      const e = db.evidence.find(x => x.id === evAction[1]);
      if (!e) return send(res, 404, { error: 'evidence not found' });
      if (evAction[2] === 'verify') {
        const ok = sha256(e.content) === e.sha256;
        audit('evidence.verify', e.filename + ' hash ' + (ok ? 'matches commitment' : 'MISMATCH'));
        save(db);
        return send(res, 200, { id: e.id, sha256: e.sha256, matches: ok });
      }
      if (evAction[2] === 'redact') {
        const clean = redact(e.content);
        const copy = { id: id('ev'), demo: e.demo, caseId: e.caseId, title: e.title + ' (redacted)', filename: e.filename.replace(/(\.\w+)?$/, '.redacted$1'), content: clean, sha256: sha256(clean), findings: scan(clean), shared: null, redactedFrom: e.id, createdAt: now() };
        db.evidence.unshift(copy);
        audit('evidence.redacted', e.filename + ' -> ' + copy.filename + ' findings ' + e.findings.length + ' -> ' + copy.findings.length);
        save(db);
        return send(res, 201, publicEvidence(copy));
      }
      // share: the gate. Dirty evidence never leaves the vault.
      if (e.findings.length > 0) {
        audit('share.blocked', e.filename + ' blocked: ' + e.findings.length + ' secret finding(s)');
        save(db);
        return send(res, 409, { error: 'share blocked: secret scanner found ' + e.findings.length + ' finding(s). Redact first.', findings: e.findings });
      }
      const up = await box.upload(e.filename, e.content);
      const sh = up.boxFileId ? await box.share(up.boxFileId) : { sharedLink: null, note: up.note };
      e.shared = { at: now(), mode: up.mode, boxFileId: up.boxFileId, sharedLink: sh.sharedLink || null, note: sh.note || up.note || null, sha256: e.sha256 };
      audit('evidence.shared', e.filename + ' mode=' + up.mode + (up.boxFileId ? ' boxFileId=' + up.boxFileId : ' (local fallback, nothing left the Sprite)'));
      save(db);
      return send(res, 200, publicEvidence(e));
    }
    return send(res, 404, { error: 'not found' });
  } catch (err) {
    audit('error', req.method + ' ' + p + ': ' + err.message); save(db);
    return send(res, 500, { error: err.message });
  }
});
if (require.main === module) server.listen(PORT, () => console.log('BountyVault listening on :' + PORT));
module.exports = { server, sha256 };
