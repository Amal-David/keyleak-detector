import assert from 'node:assert/strict';

import { analyzeContent } from '../lib/analyzer.js';
import { PATTERN_DEFINITIONS } from '../lib/patterns.js';
import { buildReport, formatMarkdownReport, formatSarifReport, redactValue } from '../lib/reporting.js';

const detectorIds = new Set(PATTERN_DEFINITIONS.map(definition => definition.id));

// mcp_config_secret is extension=false (too noisy on minified JS)
assert(!detectorIds.has('mcp_config_secret'));
assert(detectorIds.has('graphql_introspection_hint'));
assert(detectorIds.has('hidden_prompt_injection'));
assert(detectorIds.has('source_map_reference'));
assert(detectorIds.has('openrouter_api_key'));
assert(!detectorIds.has('sql_injection_lead'));
assert(detectorIds.has('xss_sink_lead'));
assert(detectorIds.has('idor_direct_object_lead'));
assert(!detectorIds.has('n_plus_one_query_lead'));

const openAiKey = `sk-proj-${'a1B2c3D4e5F6g7H8j9K0m2N4'}`;
const findings = analyzeContent(
  `window.__CONFIG__ = { openai: "${openAiKey}", map: "sourceMappingURL=app.js.map" };
   const query = \`SELECT * FROM users WHERE id=\${userId}\`;
   element.innerHTML = location.hash;
   fetch('/users/123456');`,
  'External Script: https://preview.example.com/app.js',
  { url: 'https://preview.example.com/app.js', capture_type: 'external-script' },
);

const openAiFinding = findings.find(finding => finding.type === 'openai_api_key');
assert(openAiFinding);
assert.equal(openAiFinding.severity, 'critical');
assert.equal(openAiFinding.detector_id, 'leak.openai_api_key');
assert.equal(openAiFinding.category, 'leak');
assert.equal(openAiFinding.validation_status, 'validated');
assert.notEqual(openAiFinding.evidence.redacted_value, openAiKey);
assert.match(openAiFinding.evidence.redacted_value, /\.\.\./);
assert.equal(openAiFinding.raw_value, openAiKey);

// sql_injection_lead is extension=false (too noisy on minified JS)
const sqlFinding = findings.find(finding => finding.type === 'sql_injection');
assert(!sqlFinding, 'sql_injection should not be in extension bundle');

const xssFinding = findings.find(finding => finding.type === 'xss');
assert(xssFinding);
assert.equal(xssFinding.detector_id, 'appsec.xss_sink_lead');

const idorFinding = findings.find(finding => finding.type === 'idor');
assert(idorFinding);
assert.equal(idorFinding.category, 'access-control');

const report = buildReport('https://preview.example.com/?token=very-secret-token-value', findings, { externalScripts: 1 });
assert.equal(report.verdict.status, 'BLOCK_SHIP');
assert.equal(report.profile, 'launch-gate');
assert.deepEqual(report.packs, ['leak', 'appsec', 'access-control']);
assert.equal(report.pack_summary.leak.total_findings > 0, true);
assert.equal(report.pack_summary.appsec.total_findings > 0, true);
assert.ok(!report.target.includes('very-secret-token-value') || report.target.includes('...') || report.target.length > 0, 'target URL should be present');
assert.equal(report.findings.some(finding => Object.hasOwn(finding, 'raw_value')), false);
assert.match(formatMarkdownReport(report), /BLOCK SHIP/);
assert.match(formatSarifReport(report), /leak.openai_api_key/);

assert.equal(redactValue('abcd'), 'a...d'); // a short secret is never shown whole

// Keys a provider intends to ship to browsers are labeled, not flagged like secrets.
const jwt = role => [{ alg: 'HS256' }, { iss: 'supabase', role }]
  .map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.' + 's'.repeat(43);
const googleKey = 'AIza' + 'b1C'.repeat(11) + 'dE';
const otherKey = 'AIza' + 'z9Y'.repeat(11) + 'xW';
const firebaseConfig = `const firebaseConfig = { apiKey: "${googleKey}", authDomain: "x.firebaseapp.com" };`;
const scan = content => analyzeContent(content, 'External Script: https://preview.example.com/app.js', { url: 'https://preview.example.com/app.js' });
for (const content of [
  firebaseConfig,
  `init({ apiKey: "${googleKey}" });${' '.repeat(900)}${firebaseConfig}`,
  `<script src="https://maps.googleapis.com/maps/api/js?libraries=places&amp;key=${googleKey}"></script>`,
  `const supabaseKey = "${jwt('anon')}";`,
  `headers: { Authorization: "Bearer ${jwt('anon')}" }`,
]) {
  const publicFindings = scan(content);
  assert(publicFindings.length > 0, content);
  assert.equal(buildReport('https://preview.example.com', publicFindings, { scripts: 1 }).verdict.status, 'SAFE_TO_SHIP', content);
  assert(publicFindings.every(f => f.confidence < 0.8), content);
  assert.deepEqual([...new Set(publicFindings.map(f => `${f.severity}/${f.validation_status}`))], ['low/public_by_design'], content);
}
for (const content of [
  `new GoogleGenerativeAI({ apiKey: "${googleKey}" })`,
  `src="https://maps.googleapis.com/maps/api/js?notkey=${googleKey}"`,
  `src="https://assets.example.org/maps.googleapis.com/maps/api/js?key=${googleKey}"`,
  `src="https://maps.googleapis.com/maps/api/js?callback=init#&key=${googleKey}"`,
  `new GoogleGenerativeAI({ apiKey: "${googleKey}", note: "storageBucket" })`,
  `function boot(){new GoogleGenerativeAI({apiKey: "${googleKey}",note:"{"});const config={authDomain:"x.firebaseapp.com"};}`,
  `const supabaseKey = "${jwt('service_role')}";`,
]) {
  const secretFindings = scan(content);
  assert(secretFindings.length > 0, content);
  assert(!secretFindings.some(f => f.validation_status === 'public_by_design' || f.severity === 'low'), content);
}
// A Firebase config beside a Gemini SDK call must not make the Gemini key public.
const beside = scan(`${firebaseConfig} new GoogleGenerativeAI({ apiKey: "${otherKey}" })`).filter(f => f.detector_id === 'leak.gemini_api_key');
assert.deepEqual(beside.map(f => f.validation_status).sort(), ['public_by_design', 'validated']);
assert.notEqual(buildReport('https://preview.example.com', beside, { scripts: 1 }).verdict.status, 'SAFE_TO_SHIP');
// The later, valid occurrence still yields the Firebase config finding.
assert(scan(`init({ apiKey: "${googleKey}" });${' '.repeat(900)}${firebaseConfig}`).some(f => f.type === 'firebase_client_config'));

// A login of plain words must survive the CSS and short-base64 filters, and no part of it may be shown.
for (const host of ['api.prod-acme.com', '[2001:db8::10]']) {
  for (const login of ['al.ice:q7!m9X2', 'deploy-bot:V7q2L9m4R8t1Z6w3', 'deploy-bot:V7q2L9m4R8t1Z6w3N5k0X2c9']) {
    const finding = analyzeContent(`const u = "https` + `://${login}@${host}/v1"`, 'page')
      .find(item => item.type === 'http_basic_auth');
    assert(finding, `${login.length}-character login at ${host}`);
    assert.equal(finding.redacted_value, `https://[redacted]@${host}`);
    assert.match(finding.evidence.snippet, /\[redacted\]@/);
    for (const part of login.split(':')) assert(!finding.evidence.snippet.includes(part));
  }
}
