import { isFirstPartyDomain } from './false-positives.js';
import { COMPILED_PATTERNS } from './patterns.js';

const PROVIDER_PATTERNS = Object.values(COMPILED_PATTERNS).filter(entry => entry.provider_token);

const SEVERITY_ORDER = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const SECRET_QUERY_KEYS = new Set([
  'access_token',
  'api_key',
  'apikey',
  'auth',
  'authorization',
  'client_secret',
  'code',
  'cookie',
  'key',
  'password',
  'refresh_token',
  'secret',
  'session',
  'token',
]);

const SAMPLE_MAX_FIELDS = 8;
const SAMPLE_MAX_ARRAY_ITEMS = 3;
const SAMPLE_MAX_DEPTH = 2;
const SAMPLE_MAX_OUTPUT = 1200;
const TOKEN_LIKE_SAMPLE = /^[A-Za-z0-9_+./=-]{16,}$/;
const RAW_SAMPLE_ROW_LIMIT = 2;
const RAW_SAMPLE_BYTE_LIMIT = 16 * 1024;

export function normalizeSeverity(severity) {
  const value = String(severity || 'info').toLowerCase();
  return Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, value) ? value : 'info';
}

export function severityRank(severity) {
  return SEVERITY_ORDER[normalizeSeverity(severity)];
}

export function confidenceForSeverity(severity, source = '') {
  const normalized = normalizeSeverity(severity);
  if (normalized === 'critical' || normalized === 'high') return 0.9;
  if (normalized === 'medium') return 0.7;
  const sourceText = String(source || '').toLowerCase();
  if (sourceText.includes('url') || sourceText.includes('header')) return 0.65;
  return 0.55;
}

export function redactValue(value, keepStart = 12, keepEnd = 6) {
  if (value === undefined || value === null) return '';
  const text = String(value).trim();
  if (!text) return '';
  if (text.length <= 24) {
    const kept = Math.min(4, Math.floor(text.length / 4));
    return `${text.slice(0, kept)}...${text.slice(text.length - kept)}`;
  }
  return `${text.slice(0, keepStart)}...${text.slice(-keepEnd)}`;
}

export function redactSnippet(snippet, rawValue = '', redactedValue = redactValue(rawValue)) {
  const text = String(snippet || '');
  const rawText = String(rawValue || '');
  if (!text) return '';
  if (rawText && text.includes(rawText)) {
    return text.split(rawText).join(redactedValue);
  }
  return text;
}

// PII scrubber — mirrors keyleak/privacy_filter.py so the extension's live
// browser scan masks adjacent third-party PII (emails/phones/SSN/cards) in
// evidence snippets, matching the CLI (audit gate FIX1-MF1: previously only the
// Python report path scrubbed; the extension serialized findings client-side
// with no PII masking).
const PII_PATTERNS = [
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email]'],
  [/(?<![\w])(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}\b/g, '[phone]'],
  [/\b\d{3}-\d{2}-\d{4}\b/g, '[ssn]'],
  [/\b(?:\d[ -]?){13,19}\d\b/g, '[card-or-num]'],
];

export function scrubText(text) {
  let out = String(text || '');
  if (!out) return out;
  for (const [pattern, replacement] of PII_PATTERNS) out = out.replace(pattern, replacement);
  return out;
}

function redactSampleNode(value, depth = 0) {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return '[boolean]';
  if (typeof value === 'number' || typeof value === 'bigint') return '[number]';

  if (typeof value === 'string') {
    const text = value.replace(/\s+/g, ' ').trim();
    if (!text) return '[empty string]';
    const length = Array.from(text).length;
    const scrubbed = scrubText(text);
    if (scrubbed !== text) {
      const markers = [...new Set(
        scrubbed.match(/\[(?:email|phone|ssn|card-or-num)\]/g) || [],
      )];
      return `${markers.join(' ')} [${length} chars]`;
    }
    if (TOKEN_LIKE_SAMPLE.test(text)) return `[token-like string: ${length} chars]`;
    const visible = Array.from(text).slice(0, Math.min(4, Math.max(1, length - 1))).join('');
    return `${visible}… [${length} chars]`;
  }

  if (depth >= SAMPLE_MAX_DEPTH) {
    return Array.isArray(value) ? `[nested array: ${value.length} items]` : '[nested object]';
  }
  if (Array.isArray(value)) {
    const items = value.slice(0, SAMPLE_MAX_ARRAY_ITEMS)
      .map(item => redactSampleNode(item, depth + 1));
    if (value.length > SAMPLE_MAX_ARRAY_ITEMS) {
      items.push(`[+${value.length - SAMPLE_MAX_ARRAY_ITEMS} items]`);
    }
    return items;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value).slice(0, SAMPLE_MAX_FIELDS);
    const redacted = {};
    entries.forEach(([key, item], index) => {
      const safeKey = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(key) ? key : `field_${index + 1}`;
      redacted[safeKey] = redactSampleNode(item, depth + 1);
    });
    if (Object.keys(value).length > SAMPLE_MAX_FIELDS) redacted._truncated_fields = true;
    return redacted;
  }
  return `[${typeof value}]`;
}

export function redactStructuredSample(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return '';
  const preview = JSON.stringify(redactSampleNode(rows.slice(0, 1)), null, 2);
  return preview.length <= SAMPLE_MAX_OUTPUT
    ? preview
    : `${preview.slice(0, SAMPLE_MAX_OUTPUT - 1)}…`;
}

export function boundedRawSampleRows(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return [];
  const candidates = rows.slice(0, RAW_SAMPLE_ROW_LIMIT);
  for (let count = candidates.length; count > 0; count -= 1) {
    try {
      const serialized = JSON.stringify(candidates.slice(0, count));
      if (new TextEncoder().encode(serialized).byteLength <= RAW_SAMPLE_BYTE_LIMIT) {
        return JSON.parse(serialized);
      }
    } catch (_error) {
      return [];
    }
  }
  return [];
}

export function scrubSnippet(snippet, preserve = '') {
  const text = String(snippet || '');
  if (!text) return text;
  if (!preserve) return scrubText(text);
  // Protect the already-redacted secret token from being re-masked.
  const sentinel = 'KEYLEAK_FINDING';
  const placeheld = text.split(preserve).join(sentinel);
  return scrubText(placeheld).split(sentinel).join(preserve);
}

export function redactUrl(url) {
  let text = String(url || '');
  if (!text) return '';
  // A source URL may contain credentials that never appeared in the scanned body.
  text = text.replace(/:\/\/[^/\s?#]+@/g, '://[redacted]@');
  for (const { pattern } of PROVIDER_PATTERNS) text = text.replace(pattern, '[redacted]');
  return text.replace(/([?&])([^=?&#]+)=([^&#]+)/g, (match, separator, key, value) => {
    try {
      if (!SECRET_QUERY_KEYS.has(decodeURIComponent(key).toLowerCase())) {
        if (!value.includes('%')) return match;
        const decoded = decodeURIComponent(value);
        if (!PROVIDER_PATTERNS.some(({ pattern }) => decoded.search(pattern) >= 0)) return match;
      }
    } catch {
      // A malformed escape must not leave a possibly sensitive value in the report.
    }
    return `${separator}${key}=[redacted]`;
  });
}

export function stableId(parts, prefix = 'finding') {
  const payload = parts.map(part => (part === undefined || part === null ? '' : String(part))).join('\n');
  let hash = 2166136261;
  for (let index = 0; index < payload.length; index += 1) {
    hash ^= payload.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return `${prefix}_${(hash >>> 0).toString(16).padStart(8, '0')}`;
}

export function normalizeFinding(raw) {
  const severity = normalizeSeverity(raw.severity);
  const source = redactUrl(raw.source || raw.evidence?.source || 'unknown');
  const rawValue = raw.raw_value ?? raw.value ?? raw.match ?? '';
  const redactedValue = raw.redacted_value || raw.evidence?.redacted_value || redactValue(rawValue);
  const requestUrl = redactUrl(raw.url || raw.request_url || raw.evidence?.request_url || '');
  const snippet = scrubSnippet(
    redactSnippet(raw.context || raw.snippet || raw.evidence?.snippet || '', rawValue, redactedValue),
    redactedValue,
  );
  const detectorId = raw.detector_id || `runtime:${raw.type || 'unknown'}`;
  const category = raw.category || raw.pack || (String(detectorId).includes('.') ? String(detectorId).split('.')[0] : 'leak');

  const evidence = {
    source,
    snippet,
    line: raw.line ?? null,
    request_url: requestUrl,
    response_status: raw.status ?? raw.status_code ?? raw.evidence?.response_status ?? null,
    redacted_value: redactedValue,
    sample: typeof raw.evidence?.sample === 'string'
      ? raw.evidence.sample.slice(0, SAMPLE_MAX_OUTPUT)
      : '',
    raw_sample_available: raw.evidence?.raw_sample_available === true,
  };

  const id = raw.id || stableId([
    raw.type || 'unknown',
    detectorId,
    source,
    redactedValue,
    evidence.line,
    requestUrl,
  ]);

  return {
    id,
    type: raw.type || 'unknown',
    severity,
    confidence: raw.confidence ?? confidenceForSeverity(severity, source),
    detector_id: detectorId,
    category,
    source,
    evidence,
    redacted_value: redactedValue,
    raw_value: rawValue ? String(rawValue).slice(0, 4096) : '',
    risk_reason: raw.risk_reason || raw.description || `${raw.type || 'Secret'} detected in ${source}.`,
    remediation: raw.remediation || raw.recommendation || 'Review this finding and remove exposed sensitive data.',
    references: raw.references || [],
    validation_status: raw.validation_status || 'lead',
    timestamp: raw.timestamp || Date.now(),
    content_type: raw.contentType || raw.content_type || '',
    url: requestUrl,
    capture_type: raw.capture_type || raw.captureType || '',
  };
}

export function persistentSnapshot(data) {
  const safe = JSON.parse(JSON.stringify(data));
  const stripRawValues = value => {
    if (!value || typeof value !== 'object') return;
    if (Array.isArray(value)) {
      value.forEach(stripRawValues);
      return;
    }
    delete value.raw_value;
    delete value.raw_sample_rows;
    delete value.rawSampleRows;
    for (const key of ['url', 'target', 'source', 'request_url', 'retest_command']) {
      if (typeof value[key] === 'string') value[key] = redactUrl(value[key]);
    }
    for (const nested of Object.values(value)) stripRawValues(nested);
  };
  stripRawValues(safe);
  return safe;
}

export function sanitizeStoredTabData(entries, storagePrefix) {
  const updates = {};
  for (const [key, value] of Object.entries(entries || {})) {
    if (!key.startsWith(storagePrefix)) continue;
    const safe = persistentSnapshot(value);
    if (JSON.stringify(safe) !== JSON.stringify(value)) updates[key] = safe;
  }
  return updates;
}

export function summarizeFindings(findings) {
  const summary = {
    total_findings: findings.length,
    critical_severity: 0,
    high_severity: 0,
    medium_severity: 0,
    low_severity: 0,
    info_severity: 0,
  };

  for (const finding of findings) {
    const key = `${normalizeSeverity(finding.severity)}_severity`;
    summary[key] = (summary[key] || 0) + 1;
  }
  return summary;
}

export function verdictForFindings(findings, { target = '', coverage = null } = {}) {
  const summary = summarizeFindings(findings);
  if (summary.critical_severity || summary.high_severity) {
    return {
      status: 'BLOCK_SHIP',
      label: 'BLOCK SHIP',
      reason: 'Critical or high-confidence exposures need fixing before release.',
    };
  }
  if (summary.medium_severity) {
    return {
      status: 'REVIEW',
      label: 'REVIEW',
      reason: 'Potential exposures or launch risks need human review.',
    };
  }
  const unscanned = isFirstPartyDomain(target) || coverage?.level === 'waiting';
  if (unscanned) {
    return {
      status: 'REVIEW',
      label: 'REVIEW',
      reason: isFirstPartyDomain(target)
        ? 'KeyLeak does not check providers\' own sites, so this page was not scanned.'
        : 'Nothing on this page has been scanned yet.',
    };
  }
  if (coverage?.skipped_scripts) {
    return {
      status: 'REVIEW',
      label: 'REVIEW',
      reason: 'A script on this page was not scanned: it redirects, is over 2 MB, or is on another local address. Run the full scan.',
    };
  }
  return {
    status: 'SAFE_TO_SHIP',
    label: 'SAFE TO SHIP',
    reason: 'No medium, high, or critical findings were detected in the covered browser surfaces.',
  };
}

export function buildReport(target, findings, stats = {}, extra = {}) {
  const normalizedFindings = findings.map(finding => normalizeFinding(finding))
    .sort((left, right) => severityRank(right.severity) - severityRank(left.severity));
  const reportFindings = normalizedFindings.map((finding) => {
    const { raw_value: _rawValue, ...safeFinding } = finding;
    return safeFinding;
  });

  const packs = extra.packs || ['leak', 'appsec', 'access-control'];
  const coverage = coverageForStats(stats);
  const safeTarget = redactUrl(target || '');
  return {
    target: safeTarget,
    scan_mode: 'extension-launch-gate',
    generated_at: new Date().toISOString(),
    verdict: verdictForFindings(reportFindings, { target, coverage }),
    summary: summarizeFindings(reportFindings),
    retest_command: target ? `keyleak scan ${safeTarget}` : 'keyleak scan <url>',
    findings: reportFindings,
    coverage,
    packs,
    pack_summary: summarizeByCategory(reportFindings, packs),
    profile: 'launch-gate',
    ...extra,
  };
}

export function summarizeByCategory(findings, packs = []) {
  const summary = {};
  for (const pack of packs) {
    summary[pack] = {
      total_findings: 0,
      critical_severity: 0,
      high_severity: 0,
      medium_severity: 0,
      low_severity: 0,
      info_severity: 0,
    };
  }
  for (const finding of findings) {
    const category = finding.category || 'leak';
    if (!summary[category]) {
      summary[category] = {
        total_findings: 0,
        critical_severity: 0,
        high_severity: 0,
        medium_severity: 0,
        low_severity: 0,
        info_severity: 0,
      };
    }
    summary[category].total_findings += 1;
    const key = `${normalizeSeverity(finding.severity)}_severity`;
    summary[category][key] = (summary[category][key] || 0) + 1;
  }
  return summary;
}

export function coverageForStats(stats = {}) {
  const covered = [];
  if (stats.requests) covered.push('headers and URLs');
  if (stats.bodies) covered.push('fetch/XHR bodies');
  if (stats.externalScripts) covered.push('external scripts');
  if (stats.sourceMaps) covered.push('source maps');
  if (stats.scripts) covered.push('inline scripts');
  if (stats.dataAttrs) covered.push('data attributes');
  if (stats.metaTags) covered.push('meta tags');
  if (stats.storage) covered.push('browser storage');
  if (stats.libraries) covered.push('JS library versions');
  if (stats.websockets) covered.push('WebSocket messages');
  if (stats.eventStreams) covered.push('EventSource/SSE messages');
  if (stats.devtoolsBodies) covered.push('DevTools network bodies');

  return {
    skipped_scripts: stats.skippedScripts || 0,
    level: covered.length >= 4 ? 'strong' : covered.length > 0 ? 'partial' : 'waiting',
    covered,
    note: covered.length
      ? 'Extension results are based on covered browser runtime surfaces; use full scan for attack surface checks.'
      : 'Browse or run a full local scan to collect launch-gate evidence.',
  };
}

export function formatMarkdownReport(report) {
  const lines = [
    `# KeyLeak Extension Report: ${report.verdict.label}`,
    '',
    `- Target: \`${report.target || 'unknown'}\``,
    `- Packs: \`${(report.packs || []).join(', ') || 'none'}\``,
    `- Generated: \`${report.generated_at}\``,
    `- Reason: ${report.verdict.reason}`,
    `- Re-test: \`${report.retest_command}\``,
    '',
    '## Coverage',
    report.coverage.covered.length ? report.coverage.covered.map(item => `- ${item}`).join('\n') : '- No browser surfaces covered yet.',
    '',
    '## Findings',
  ];

  if (!report.findings.length) {
    lines.push('No findings detected in covered browser surfaces.');
    return lines.join('\n');
  }

  for (const finding of report.findings) {
    lines.push(
      '',
      `### ${finding.severity.toUpperCase()}: ${finding.type}`,
      `- ID: \`${finding.id}\``,
      `- Detector: \`${finding.detector_id}\``,
      `- Pack: \`${finding.category || 'unknown'}\``,
      `- Source: \`${finding.source}\``,
      `- Evidence: \`${finding.evidence.redacted_value}\``,
      `- Why it matters: ${finding.risk_reason}`,
      `- Fix: ${finding.remediation}`,
      `- Validation: \`${finding.validation_status}\``,
    );
  }
  return lines.join('\n');
}

export function formatSarifReport(report) {
  const rules = new Map();
  const results = [];

  for (const finding of report.findings) {
    rules.set(finding.detector_id, {
      id: finding.detector_id,
      name: finding.type,
      shortDescription: { text: finding.type },
      fullDescription: { text: finding.risk_reason },
      help: { text: finding.remediation },
      properties: { category: finding.category || '' },
    });
    results.push({
      ruleId: finding.detector_id,
      level: finding.severity === 'critical' || finding.severity === 'high' ? 'error' : finding.severity === 'medium' ? 'warning' : 'note',
      message: { text: finding.risk_reason },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.source },
            region: { startLine: finding.evidence.line || 1 },
          },
        },
      ],
      partialFingerprints: { findingId: finding.id },
      properties: { category: finding.category || '' },
    });
  }

  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'KeyLeak Detector Chrome Extension',
            informationUri: 'https://github.com/Amal-David/keyleak-detector',
            rules: Array.from(rules.values()),
          },
        },
        results,
      },
    ],
  }, null, 2);
}
