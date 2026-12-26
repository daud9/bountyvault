'use strict';
// Box access through the Fly Sprites connector gateway.
// The Box OAuth token lives in the Fly organization, never on this Sprite.
// Calls carry NO Authorization header: the gateway identifies the calling
// Sprite, checks the connector access policy, and attaches the credential.
// Docs: https://docs.fly.io/sprites/concepts/connectors
//
// Gateway bases:
//   Sprites 2: http://sprite.internal/v1/gateway/<provider>/<connection_id>
//   Sprites 1: https://api.sprites.dev/v1/gateway/<provider>/<connection_id>
// Discovery: GET <gateway-root>/list returns connected providers with
// gateway_base_url. BOX_GATEWAY_BASE_URL env pins a base URL by hand.
const fs = require('node:fs');
// sprite.internal only resolves inside a Sprites 2 Sprite (which carries
// /.fly/AGENTS.md); probing it elsewhere can hang on DNS, so gate it.
const ON_SPRITE2 = fs.existsSync('/.fly/AGENTS.md') || !!process.env.SPRITE_NAME;
const GATEWAY_ROOTS = [
  process.env.SPRITES_GATEWAY_ROOT,
  ON_SPRITE2 ? 'http://sprite.internal/v1/gateway' : null, // Sprites 2
  'https://api.sprites.dev/v1/gateway',                    // Sprites 1
].filter(Boolean);

let cached = null; // { base, provider, connectionId, discoveredAt, source }
let lastMissAt = 0; // negative cache so local fallback stays fast

async function fetchJson(url, opts = {}, timeoutMs = 8000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...opts, signal: ctl.signal, headers: { Connection: 'close', ...(opts.headers || {}) } });
    const text = await res.text();
    let body = null;
    try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 500) }; }
    return { status: res.status, body };
  } finally { clearTimeout(t); }
}

async function discover() {
  if (process.env.BOX_GATEWAY_BASE_URL) {
    cached = { base: process.env.BOX_GATEWAY_BASE_URL.replace(/\/$/, ''), provider: 'box', source: 'env BOX_GATEWAY_BASE_URL', discoveredAt: new Date().toISOString() };
    return cached;
  }
  if (Date.now() - lastMissAt < 30000) return null;
  for (const root of GATEWAY_ROOTS) {
    try {
      const { status, body } = await fetchJson(root + '/list', {}, 2500);
      if (status !== 200 || !body) continue;
      const conns = body.connections || body.connected || [];
      const box = conns.find(c => /box/i.test(c.provider || c.name || c.id || ''));
      if (box && box.gateway_base_url) {
        cached = { base: box.gateway_base_url.replace(/\/$/, ''), provider: box.provider || 'box', connectionId: box.id || box.connection_id || null, source: 'gateway discovery ' + root + '/list', discoveredAt: new Date().toISOString() };
        return cached;
      }
    } catch { /* not inside a Sprite, or gateway unreachable: local fallback */ }
  }
  cached = null;
  lastMissAt = Date.now();
  return null;
}

async function status() {
  const conn = cached || await discover();
  // Proof panel data: names (never values) of env vars that look like secrets.
  const secretEnvNames = Object.keys(process.env).filter(k => /^box_|token|secret|api[_-]?key|password/i.test(k));
  return {
    connected: !!conn,
    mode: conn ? 'box-connector' : 'local-fallback',
    base: conn ? conn.base : null,
    source: conn ? conn.source : 'no connector discovered (not on a Sprite, or Box connector not granted to this Sprite)',
    authorizationHeaderSent: false,
    secretEnvVarNamesOnSprite: secretEnvNames,
  };
}

// Box API paths appended to the gateway base (Box API 2.0):
//   GET  /2.0/folders/0/items        list root folder
//   POST /upload/files/content       multipart upload (attributes + file)
//   PUT  /2.0/files/<id>             create shared link
async function listRoot() {
  const conn = cached || await discover();
  if (!conn) return { mode: 'local-fallback', items: [] };
  const { status: code, body } = await fetchJson(conn.base + '/2.0/folders/0/items?limit=50');
  if (code !== 200) throw new Error('Box list via gateway failed: HTTP ' + code + ' ' + JSON.stringify(body).slice(0, 300));
  return { mode: 'box-connector', items: (body.entries || []).map(e => ({ id: e.id, name: e.name, type: e.type, size: e.size ?? null })) };
}

async function upload(filename, content) {
  const conn = cached || await discover();
  if (!conn) return { mode: 'local-fallback', boxFileId: null, note: 'Stored on Sprite disk only. Connect the Box connector and grant this Sprite access to upload for real.' };
  const form = new FormData();
  form.append('attributes', JSON.stringify({ name: filename, parent: { id: process.env.BOX_FOLDER_ID || '0' } }));
  form.append('file', new Blob([content], { type: 'text/plain' }), filename);
  const { status: code, body } = await fetchJson(conn.base + '/upload/files/content', { method: 'POST', body: form }, 30000);
  if (code === 409 && body.context_info && body.context_info.conflicts) {
    const c = body.context_info.conflicts;
    return { mode: 'box-connector', boxFileId: c.id, name: filename, size: null, note: 'Already in Box (same name), reusing existing file.' };
  }
  if (code !== 201 && code !== 200) throw new Error('Box upload via gateway failed: HTTP ' + code + ' ' + JSON.stringify(body).slice(0, 300));
  const entry = (body.entries && body.entries[0]) || body;
  return { mode: 'box-connector', boxFileId: entry.id, name: entry.name, size: entry.size ?? null };
}

async function share(boxFileId) {
  const conn = cached || await discover();
  if (!conn || !boxFileId) return { mode: 'local-fallback', sharedLink: null, note: 'No Box file to share yet (local fallback).' };
  const { status: code, body } = await fetchJson(conn.base + '/2.0/files/' + encodeURIComponent(boxFileId), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ shared_link: { access: 'open', permissions: { can_download: true, can_preview: true } } }),
  });
  if (code !== 200) return { mode: 'box-connector', sharedLink: null, note: 'File is in Box. Shared-link endpoint is not supported by the Box connector (HTTP ' + code + '), create the link in Box if needed.' };
  return { mode: 'box-connector', sharedLink: body.shared_link ? body.shared_link.url : null };
}

module.exports = { discover, status, listRoot, upload, share };
