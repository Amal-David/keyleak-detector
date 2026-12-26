import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';

import { analyzeContent, analyzeHeaders, analyzeUrl } from '../lib/analyzer.js';
import { buildReport } from '../lib/reporting.js';

// Fake keys, built at run time so that no scanner mistakes this file for a leak.
let counter = 0;
function random(length, alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789') {
  let out = '';
  while (out.length < length) {
    for (const byte of createHash('sha256').update(String(counter++)).digest()) out += alphabet[byte % alphabet.length];
  }
  return out.slice(0, length);
}
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const jwt = claims => `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(claims)}.${random(43)}`;
const openai = () => `sk-${'proj-'}${random(48)}`;
const stripe = () => `sk_${'live_'}${random(24)}`;
const aws = () => `AK${'IA'}${random(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
const google = () => `AI${'za'}${random(35)}`;

const APP = 'https://app.acme.dev/main.js';
const scan = (content, { url = APP, source = `External Script #1: ${url}`, ...meta } = {}) => (
  analyzeContent(content, source, { url, ...meta })
);
const alarms = findings => findings.filter(finding => ['critical', 'high', 'medium'].includes(finding.severity));

test('provider credentials survive header filtering and stay masked in reports', () => {
  const hex = length => random(length, '0123456789abcdef');
  const values = {
    doppler_token: 'dp.' + 'st.prod-eu.' + random(44),
    digitalocean_token: 'doo' + '_v1_' + hex(64),
    posthog_personal_key: 'ph' + 'x_' + random(49),
    posthog_project_secret: 'ph' + 's_' + random(48),
    sonarqube_token: 'sq' + 'p_' + hex(40),
    rubygems_api_key: 'ruby' + 'gems_' + hex(48),
    trigger_dev_secret: 'tr_' + 'preview_sk_' + random(24),
    resend_api_key: 're_' + random(8) + '_' + random(24),
    google_oauth_client_secret: 'GOC' + 'SPX-' + random(26) + '_-',
    postman_api_key: 'PM' + 'AK-' + hex(24) + '-' + hex(34),
    postman_collection_key: 'PM' + 'AT-' + random(26, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'),
    neon_api_key: 'na' + 'pi_' + random(64),
  };
  const findings = scan(Object.values(values).join('\n'));
  assert.deepEqual(findings.map(f => f.type).sort(), Object.keys(values).sort());
  const output = JSON.stringify(buildReport(APP, findings, { scripts: 1 }));
  for (const [type, value] of Object.entries(values)) {
    const headers = analyzeHeaders([{ name: 'Authorization', value }], 'Request Header', { url: APP });
    assert.deepEqual(headers.map(f => f.type), [type]);
    assert(!output.includes(value), type);
    assert.equal(scan('x' + value + ' ' + value + '_').length, 0, type);
  }
  assert.equal(scan('phc_' + random(48) + ' sqb_' + hex(40)).length, 0);
});

test('a provider key is found wherever a customer can publish one', () => {
  for (const url of [
    APP, 'https://acme.vercel.app/a.js', 'https://d1.cloudfront.net/a.js', 'https://acme.s3.amazonaws.com/a.js',
    'https://storage.googleapis.com/acme/a.js', 'https://cdn.jsdelivr.net/gh/acme/app/a.js',
    'https://www.netflix.com/a.js', 'https://shop.budget.com/a.js', 'https://app.acme.dev/translate.js?ref=github.com',
  ]) assert.equal(scan(`x("${openai()}")`, { url }).length, 1, url);
});

test('a storage link or signed link elsewhere in the text does not hide a key', () => {
  const signed = `https://acme.s3.amazonaws.com/a.png?X-Amz-Credential=${aws()}%2F20261224&X-Amz-Signature=${random(64)}`;
  const findings = scan(`img="${signed}";cls="cols3-wide";q="/q?se=1";x("${stripe()}")`);
  assert.deepEqual(findings.map(finding => finding.type), ['stripe_secret_key']);

  const key = aws();
  const both = scan(`a="https://acme.s3.amazonaws.com/a?X-Amz-Credential=${key}&X-Amz-Signature=1";k="${key}"`);
  assert.deepEqual(both.map(finding => finding.type), ['aws_access_key']);
});

test('only the signing parameter of a signed link is skipped', () => {
  const findings = scan(`fetch("https://api.acme.dev/pay?api_key=${stripe()}&signature=${random(20)}")`);
  assert.deepEqual(findings.map(finding => finding.type), ['stripe_secret_key']);
});

test('keys in meta tags, long tokens, short codes and lookalike headers are found', () => {
  assert.equal(scan(openai(), { url: '', source: 'Meta tag (app-config)' }).length, 1);
  assert.equal(scan(`x("${jwt({ sub: random(1200) })}")`).length, 1);
  for (const code of ['483920', '4839', '111222']) assert.equal(scan(`{"otp":"${code}"}`)[0]?.type, 'otp_in_response', code);
  assert.equal(analyzeHeaders([{ name: 'x-server-info', value: stripe() }], 'Response Header', { url: APP }).length, 1);
});

test('a key the page sends to a provider is reported, the visitor session is not', () => {
  const page = { pageUrl: 'https://app.acme.dev/', url: 'https://api.openai.com/v1/responses' };
  const authorization = value => analyzeHeaders([{ name: 'Authorization', value: `Bearer ${value}` }], 'Request Header', page);
  assert.equal(authorization(openai()).length, 1);
  assert.deepEqual(authorization(jwt({ sub: '1' })), []);
  assert.deepEqual(analyzeHeaders([{ name: 'Cookie', value: `s=${jwt({ sub: '1' })}` }], 'Request Header', { url: APP }), []);

  const sent = (url, pageUrl = 'https://app.acme.dev/') => analyzeUrl(url, { pageUrl }).length;
  assert.equal(sent(`https://generativelanguage.googleapis.com/v1/models?key=${google()}`), 1);
  assert.equal(sent(`https://identitytoolkit.googleapis.com/v1/accounts?key=${google()}`), 0);
  assert.equal(sent(`https://api.openai.com/?key=${openai()}`, 'https://platform.openai.com/'), 0);
});

test('harmless text raises no alarm', () => {
  for (const text of [
    'AKIAIOSFODNN7EXAMPLE', '{"pincode":"560001"}', '{"otp":"123456789012"}', 'class="sk-indigo-twilight-color-fade-1"', 'https://admin:password@db.acme.dev/',
    `https://ci:${random(16)}@localhost:3000/`, 'if(user.isAdmin===!0){a()}', 'https://docs.acme.dev/webhooks/overview',
    `{apiKey:"${google()}",authDomain:"a.firebaseapp.com"}`,
  ]) assert.deepEqual(alarms(scan(text)), [], text);
});

test('a session token in storage is low, a service_role key there is not', () => {
  const storage = value => scan(`k=${value}`, { url: '', source: 'Browser Storage (localStorage:k)' })[0].severity;
  assert.equal(storage(jwt({ sub: '1' })), 'low');
  assert.equal(storage(jwt({ iss: 'supabase', role: 'service_role' })), 'critical');
});

test('no finding shows any key found beside it, even cut off or in a URL', () => {
  const keys = [aws(), openai(), stripe()];
  const url = `https://app.acme.dev/a?k=${keys[0]}`;
  const text = `${keys.map(key => `"${key}"`).join(',')}${' '.repeat(200)}"${keys[2]}","${openai()}"`;
  const findings = [...scan(text, { url }), ...analyzeUrl(url)];
  assert.equal(findings.length, 5);
  const report = JSON.stringify(buildReport('https://app.acme.dev/', findings, { scripts: 1 }));
  for (const key of keys) {
    for (let index = 0; index + 13 <= key.length; index += 1) assert(!report.includes(key.slice(index, index + 13)));
  }
});

test('an unscanned page is not called safe', () => {
  const verdict = (target, stats) => buildReport(target, [], stats).verdict.status;
  assert.equal(verdict('https://app.acme.dev/', { scripts: 1 }), 'SAFE_TO_SHIP');
  assert.equal(verdict('https://app.acme.dev/', {}), 'REVIEW');
  assert.equal(verdict('https://github.com/acme', { scripts: 1 }), 'REVIEW');
});
