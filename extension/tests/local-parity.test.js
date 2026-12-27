import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeContent } from '../lib/analyzer.js';
import { buildReport, persistentSnapshot } from '../lib/reporting.js';
import { scanInputs } from '../../web/src/engine.js';

const token = 'gh' + 'p_' + 'g7Cs42'.repeat(6);
const other = 'AK' + 'IA' + 'B2NKH4J3'.repeat(2);
const password = 'B2NKH4J3'.repeat(2);
const page = 'https://app.invalid/';

test('bearer findings include punctuation and padding through the end of the credential', () => {
  for (const value of [password + '+/' + password + '==', '/' + password + '~' + password + '-', password.repeat(2) + '.==']) {
    const findings = analyzeContent('Authorization: Bearer ' + value + '; next');
    assert.equal(findings.length, 1);
    assert.equal(findings[0].type, 'bearer_token');
    assert(findings[0].raw_value === value);
    assert(!JSON.stringify(persistentSnapshot(findings)).includes(value));
  }
  assert.deepEqual(analyzeContent('Bearer /assets/components/application.js'), []);
});

test('an ignored URL login does not consume a later production match', () => {
  const login = 'svc:' + password;
  const remote = 'https://' + login + '@db.acme.dev/';
  for (const host of ['localhost', 'example.org']) {
    const local = 'https://' + login + '@' + host;
    assert.deepEqual(analyzeContent(local), []);
    const matches = analyzeContent(local + ' ' + remote);
    assert.deepEqual(matches.map(f => f.type), ['http_basic_auth']);
    assert(!JSON.stringify(buildReport(page, matches)).includes(login));
  }
});

test('URL-encoded leading password characters are distinct from format placeholders', () => {
  for (const scheme of ['postgres', 'https']) {
    const url = value => scheme + '://svc:' + value + '@db.acme.dev/';
    assert.equal(analyzeContent(url('%40' + password)).length, 1);
    assert.equal(analyzeContent(url('%PASSWORD%')).length, 0);
  }
});

test('public bearer prefixes and database defaults do not raise private credential alerts', async () => {
  const safe = ['pk_', 'public_', 'publishable-', 'client-id-', 'client_id_'].map(prefix => 'Bearer ' + prefix + password.repeat(2));
  safe.push('postgres://svc:redis@db.acme.dev/', 'postgres://svc:deploy_password@db.acme.dev/');
  const content = safe.join('\n') + '\nBearer private_' + password.repeat(2);
  const report = await scanInputs([{ name: 'app.js', content }]);
  assert.deepEqual(report.findings.map(f => f.type), ['bearer_token']);
  assert.equal(analyzeContent(safe.join('\n')).length, 0);
});

test('findings do not expose adjacent values skipped by the cap or signing filter', () => {
  const batch = Array.from({ length: 50 }, (_, i) => token.slice(0, -2) + String(i).padStart(2, '0')).join('\n');
  const signed = 'https://bucket.invalid/?X-Amz-Credential=' + other;
  for (const [text, count] of [[batch + '\n' + other, 50], [other + '\n' + batch, 50], [signed + '\n' + token, 1]]) {
    const findings = analyzeContent(text);
    assert.equal(findings.length, count);
    assert(!JSON.stringify(persistentSnapshot(findings)).includes(other));
  }
});

test('report URLs and source labels mask credentials absent from the body', () => {
  for (const [url, marker] of [
    [page + other + '/bundle.js', other],
    [page + 'bundle.js?token=' + password, password],
    [page + 'bundle.js?%74oken=' + password, password],
    [page + 'bundle.js?ref=' + token.replace('_', '%5F'), token.replace('_', '%5F')],
    ['https://svc:' + password + '@app.invalid/bundle.js', password],
  ]) {
    const findings = analyzeContent(token, 'External Script: ' + url, { url });
    assert.equal(findings.length, 1);
    assert(!JSON.stringify(persistentSnapshot({ url, findings, report: buildReport(url, findings) })).includes(marker));
  }
});
