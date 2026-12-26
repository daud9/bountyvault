'use strict';
// Secret scanner: finds credential-shaped strings in evidence text.
// Findings never include the secret value, only type, line and a masked preview.
const PATTERNS = [
  { type: 'private-key-block', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { type: 'aws-access-key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b/g },
  { type: 'slack-token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: 'stripe-live-key', re: /\b[rs]k_live_[A-Za-z0-9]{16,}\b/g },
  { type: 'openai-style-key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g },
  { type: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { type: 'bearer-token', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/g },
  { type: 'cookie-header', re: /\b(?:Cookie|Set-Cookie):\s*[^\s;]{3,}=[^\s;]{8,}/gi },
  { type: 'assigned-secret', re: /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|private[_-]?key|secret)\s*[:=]\s*["']?[^\s"']{8,}/gi },
  { type: 'hex-private-key', re: /\b(?:0x)?[0-9a-fA-F]{64}\b/g },
];
function mask(s) { return s.length <= 8 ? '********' : s.slice(0, 4) + '…' + s.slice(-2) + ' (' + s.length + ' chars)'; }
function scan(text) {
  const findings = [];
  const lines = String(text).split('\n');
  for (const { type, re } of PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      // A bare 64-hex string is often a tx hash or our own SHA-256 commitment.
      // Only flag it when the surrounding line smells like a key.
      if (type === 'hex-private-key') {
        const line = lines[text.slice(0, m.index).split('\n').length - 1] || '';
        if (!/key|secret|seed|mnemonic|wallet/i.test(line)) continue;
        if (/sha-?256|hash|commitment|tx/i.test(line)) continue;
      }
      if (/\[REDACTED[:\]]/.test(m[0])) continue;
      findings.push({ type, line: text.slice(0, m.index).split('\n').length, preview: mask(m[0]) });
      if (m.index === re.lastIndex) re.lastIndex++;
    }
  }
  return findings.sort((a, b) => a.line - b.line);
}
function redact(text) {
  let out = String(text);
  for (const { type, re } of PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, (match, offset, whole) => {
      if (type === 'hex-private-key') {
        const lineStart = whole.lastIndexOf('\n', offset) + 1;
        const line = whole.slice(lineStart, whole.indexOf('\n', offset) < 0 ? whole.length : whole.indexOf('\n', offset));
        if (!/key|secret|seed|mnemonic|wallet/i.test(line) || /sha-?256|hash|commitment|tx/i.test(line)) return match;
      }
      const eq = match.match(/^([^:=]*[:=]\s*["']?)/);
      return (eq && type === 'assigned-secret' ? eq[1] : '') + '[REDACTED:' + type + ']';
    });
  }
  return out;
}
module.exports = { scan, redact, PATTERNS };
