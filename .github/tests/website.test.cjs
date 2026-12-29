const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const config = require('../../website/vercel.json');
const html = readFileSync('website/index.html', 'utf8');

test('site assets are compatible with the content security policy', () => {
  assert.doesNotMatch(html, /<style\b|\s(?:style|on\w+)=|<script(?![^>]*\bsrc=)/i);
  for (const asset of ['styles.css', 'copy.js']) {
    assert.ok(html.includes(`"/${asset}"`));
    assert.ok(readFileSync(`website/${asset}`, 'utf8').trim());
  }
  assert.match(html, /id="copy-btn"/);
  assert.match(html, /id="install-cmd"/);
});

test('security headers cover every route', () => {
  const rule = config.headers.find(({ source }) => source === '/(.*)');
  const headers = new Map(rule.headers.map(({ key, value }) => [key, value]));
  assert.equal(headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(headers.get('X-Frame-Options'), 'DENY');
  assert.equal(headers.get('Referrer-Policy'), 'strict-origin-when-cross-origin');
  assert.match(headers.get('Strict-Transport-Security'), /^max-age=[1-9]\d{7,}/);
  assert.match(headers.get('Permissions-Policy'), /camera=\(\)/);
  const policy = headers.get('Content-Security-Policy').split(/;\s*/);
  for (const directive of ["default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"]) {
    assert.ok(policy.includes(directive), directive);
  }
});
