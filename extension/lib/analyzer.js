/**
 * Content analyzer for KeyLeak Detector.
 * Scans text content for secrets using compiled regex patterns.
 */

import { COMPILED_PATTERNS } from './patterns.js';
import {
  hostOf, isBrowserInternal, isBrowserServiceToken, isFalsePositive, isFirstPartyDomain,
  isInfraHeader, isPlaceholderUrl, isSessionHeader, isSigningParameter, isVendorScript,
} from './false-positives.js';
import { confidenceForSeverity, normalizeFinding, redactValue } from './reporting.js';

// Keys a provider intends to ship to browsers. A match is only "public by
// design" when the value itself proves it. Mirrors _public_by_design_key in
// keyleak/local_scanner.py.
const FIREBASE_KEY_ASSIGNMENT = /apiKey['"\s:=]+(AIza[0-9A-Za-z_-]{35})(?![\w-])/gi;
// A property name, not a string value that happens to contain the word.
const FIREBASE_CONFIG_PROPERTY = /(?:authDomain|storageBucket|messagingSenderId)['"]?\s*:/i;
// The host must start the URL and `key` must be a whole query parameter, not
// part of the fragment.
const MAPS_JS_KEY = /(?<![\w.:/-])(?:https?:)?\/\/maps\.googleapis\.com\/maps\/api\/js\?(?:[^\s'"<>#]*[&;])?key=(AIza[0-9A-Za-z_-]{35})(?![\w-])/gi;
const CONFIG_OBJECT_SPAN = 600;
const GOOGLE_BROWSER_KEY_TEXT = {
  risk_reason: 'Google browser API key (Firebase web config or Maps JavaScript). Public by design: it is protected by the key\'s referrer and API restrictions, not by secrecy.',
  remediation: 'Confirm in Google Cloud Console that the key is restricted by HTTP referrer and to the APIs it needs.',
};
const SUPABASE_ANON_KEY_TEXT = {
  risk_reason: 'Supabase anon key. Public by design: row-level security protects the data, not the key.',
  remediation: 'Confirm RLS is enabled on every table, then run a scan with BaaS validation to test access.',
};

// True when content[start, end) sits in an object literal that also has a
// Firebase config property. `apiKey: AIza...` alone also fits a Gemini SDK
// call, and a Firebase config may sit right beside one. Only the brace-free
// text around the key counts: it must open with `{` and it ends at the next
// brace of either kind, so a nested object or a brace inside a string can only
// leave a key unlabeled.
function inFirebaseConfig(content, start, end) {
  const before = content.slice(Math.max(0, start - CONFIG_OBJECT_SPAN), start);
  const opening = Math.max(before.lastIndexOf('{'), before.lastIndexOf('}'));
  if (opening < 0 || before[opening] !== '{') return false;
  const after = content.slice(end, end + CONFIG_OBJECT_SPAN);
  const closing = after.search(/[{}]/);
  if (closing < 0) return false;
  return FIREBASE_CONFIG_PROPERTY.test(before.slice(opening) + content.slice(start, end) + after.slice(0, closing));
}

const SUPABASE_ADMIN_KEY_TEXT = {
  risk_reason: 'Supabase service_role key. It bypasses row-level security and can read and change every table.',
  remediation: 'Rotate the key in the Supabase dashboard and use it only in server code. Client code needs the anon or publishable key.',
};

function supabaseRole(token) {
  try {
    const payload = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(atob(payload));
    return claims?.iss === 'supabase' ? claims.role : '';
  } catch {
    return '';
  }
}

function publicByDesignKey(findingType, value, content) {
  if (findingType === 'gemini_api_key') {
    for (const match of content.matchAll(MAPS_JS_KEY)) {
      if (match[1] === value) return GOOGLE_BROWSER_KEY_TEXT;
    }
    for (const match of content.matchAll(FIREBASE_KEY_ASSIGNMENT)) {
      if (match[1] === value && inFirebaseConfig(content, match.index, match.index + match[0].length)) return GOOGLE_BROWSER_KEY_TEXT;
    }
  }
  if ((findingType === 'jwt_token' || findingType === 'bearer_token') && supabaseRole(value) === 'anon') return SUPABASE_ANON_KEY_TEXT;
  return null;
}

const CONTEXT_LENGTH = 60;

// Every place a found secret appears, including repeats that made no finding.
function secretSpans(content, secrets) {
  const spans = [];
  for (const { value, redacted } of secrets) {
    for (let start = content.indexOf(value); start !== -1; start = content.indexOf(value, start + value.length)) {
      spans.push({ start, end: start + value.length, redacted });
    }
  }
  return spans.sort((left, right) => left.start - right.start);
}

// The text around a match, with every secret that reaches into it redacted.
function contextAround(content, matchStart, matchEnd, spans) {
  const start = Math.max(0, matchStart - CONTEXT_LENGTH);
  const end = Math.min(content.length, matchEnd + CONTEXT_LENGTH);
  let text = start > 0 ? '...' : '';
  let position = start;
  for (const span of spans) {
    if (span.end <= position || span.start >= end) continue;
    if (span.start > position) text += content.slice(position, span.start);
    if (span.start >= position || position === start) text += span.redacted;
    position = span.end;
  }
  if (position < end) text += content.slice(position, end);
  return (text + (end < content.length ? '...' : '')).replace(/\n/g, ' ');
}

/**
 * Analyze text content for potential secrets.
 * @param {string} content - The text to scan
 * @param {string} source - Where the content came from (e.g. 'Response Body', 'Request Header')
 * @returns {Array<Object>} Array of findings
 */
export function analyzeContent(content, source = '', meta = {}) {
  const findings = [];
  if (!content || typeof content !== 'string' || content.length < 10) return findings;

  // Skip obviously non-secret content types
  if (content.length > 5 * 1024 * 1024) return findings; // >5MB, skip

  if (isFirstPartyDomain(meta.pageUrl || '')) return findings;
  if (isBrowserInternal(source) || isBrowserInternal(meta.url || '')) return findings;
  if (isBrowserServiceToken(source) || isInfraHeader(source)) return findings;

  // What a provider's host returns is its own. What the page sends there is not:
  // a provider key in the URL or headers is the page's, exposed to every visitor.
  const resourceUrl = meta.url || /https?:\/\/\S+/.exec(source)?.[0] || '';
  const sentByPage = source === 'URL' || source.startsWith('Request Header');
  const providerHost = isFirstPartyDomain(resourceUrl) || isVendorScript(resourceUrl);
  if (providerHost && !sentByPage) return findings;
  const providerTokensOnly = providerHost || isSessionHeader(source);

  const seen = new Set(); // deduplicate by value
  const matches = [];
  const secrets = [];
  let omitContext = false;

  scan: for (const [name, entry] of Object.entries(COMPILED_PATTERNS)) {
    if (providerTokensOnly && !entry.provider_token) continue;
    // Clone regex to reset lastIndex
    const regex = new RegExp(entry.pattern.source, entry.pattern.flags);
    let match;

    while ((match = regex.exec(content)) !== null) {
      // Extract the captured group or full match
      const captureIndex = entry.capture_group || 0;
      const value = (match[captureIndex] || match[1] || match[0]).trim();

      // Checked before dedupe: an occurrence rejected for where it sits must not
      // hide a later one of the same key.
      if (isSigningParameter(content, match.index)) {
        omitContext = true;
        continue;
      }
      if (name === 'firebase_client_config' && !inFirebaseConfig(content, match.index, match.index + match[0].length)) continue;
      if (isPlaceholderUrl(match[0])) continue;

      // Skip duplicates within this content block
      const dedupeKey = `${name}:${value}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      // Skip false positives
      // Google's browser APIs take the public key in the URL; only Gemini bills on it.
      if (providerHost && value.startsWith('AIza') && hostOf(resourceUrl) !== 'generativelanguage.googleapis.com') continue;
      // A bare user:password looks like a CSS declaration, so judge the whole URL.
      if (isFalsePositive(name === 'http_basic_auth' ? match[0] : value, entry)) continue;

      const isSecret = (entry.category === 'leak' && entry.severity !== 'low') || name === 'otp_in_response';
      let redacted = isSecret || value.length > 24 ? redactValue(value) : value;
      // redactValue keeps part of a value, which would show part of the login.
      if (name === 'http_basic_auth') redacted = '[redacted]';
      if (isSecret) secrets.push({ value, redacted });

      const finding = {
        type: entry.finding_type || name,
        raw_value: value,
        redacted_value: name === 'http_basic_auth' ? match[0].replace(value, redacted) : redacted,
        severity: entry.severity,
        detector_id: entry.detector_id || name,
        category: entry.category || entry.pack || 'leak',
        risk_reason: entry.description,
        remediation: entry.remediation,
        references: entry.references || [],
        validation_status: entry.validation_status || 'lead',
        source,
        timestamp: Date.now(),
        ...meta,
      };

      const findingType = entry.finding_type || name;
      const isJwt = ['jwt_token', 'bearer_token'].includes(findingType);
      if (isJwt && supabaseRole(value) === 'service_role') {
        Object.assign(finding, SUPABASE_ADMIN_KEY_TEXT, { severity: 'critical' });
      } else if (isJwt && source.startsWith('Browser Storage')) {
        finding.severity = 'low';
        finding.risk_reason = 'The site keeps a session token in browser storage, where any script on the page can read it.';
        finding.remediation = 'Prefer an HttpOnly cookie for the session.';
      }
      const publicKey = publicByDesignKey(findingType, value, content);
      if (publicKey) {
        finding.severity = 'low';
        finding.validation_status = 'public_by_design';
        finding.risk_reason = publicKey.risk_reason;
        finding.remediation = publicKey.remediation;
      } else if (findingType === 'gemini_api_key' && value.startsWith('AIza')) {
        // No proof the key is a browser key: broad Maps/Firebase markers only soften it to medium.
        const contentLower = content.toLowerCase();
        const sourceLower = source.toLowerCase();
        const MAPS_MARKERS = [
          'maps.googleapis.com', 'googleapis.com/maps', 'google.maps',
          'firebaseconfig', 'firebaseapp', 'firebase.google.com', 'firebase',
          'google-analytics.com', 'googletagmanager.com',
          'gapi.client', 'accounts.google.com',
          'gtag(', 'ga(', 'googleanalyticsobject',
          'youtube.googleapis.com', 'maps.google.com',
          '@firebase/', 'firebase/performance', 'firebase/auth',
          'firebase/firestore', 'firebase/storage', 'firebase/messaging',
        ];
        if (MAPS_MARKERS.some(m => contentLower.includes(m) || sourceLower.includes(m))) {
          finding.type = 'google_client_api_key';
          finding.severity = 'medium';
          finding.risk_reason = 'Google Maps/Firebase client API key (referrer-restricted, expected in browser bundles).';
          finding.remediation = 'Verify the key has referrer restrictions set in Google Cloud Console. Client-side Google API keys are expected but should be locked to your domain.';
        }
      }

      matches.push({ finding, start: match.index, end: match.index + match[0].length });

      // Cap at 50 findings per content block to prevent flooding
      if (matches.length >= 50) {
        omitContext = true;
        break scan;
      }
    }
  }

  // A skipped signing parameter or unreached match may still be in a neighbour's snippet.
  const hide = text => secrets.reduce((out, secret) => out.split(secret.value).join(secret.redacted), String(text || ''));
  const spans = omitContext ? [] : secretSpans(content, secrets);
  return matches.map(({ finding, start, end }) => normalizeFinding({
    ...finding,
    source: hide(source),
    url: hide(meta.url),
    context: omitContext ? finding.redacted_value : contextAround(content, start, end, spans),
  }));
}

/**
 * Analyze HTTP headers for secrets.
 * @param {Array<{name: string, value: string}>} headers
 * @param {string} source
 * @returns {Array<Object>}
 */
export function analyzeHeaders(headers, source = 'Headers', meta = {}) {
  const findings = [];
  if (!headers) return findings;

  for (const header of headers) {
    const headerStr = `${header.name}: ${header.value}`;
    findings.push(...analyzeContent(headerStr, `${source} (${header.name})`, meta));
  }

  return findings;
}

/**
 * Analyze a URL for secrets in query parameters and path.
 * @param {string} url
 * @returns {Array<Object>}
 */
export function analyzeUrl(url, meta = {}) {
  if (!url) return [];
  return analyzeContent(url, 'URL', { ...meta, url });
}
