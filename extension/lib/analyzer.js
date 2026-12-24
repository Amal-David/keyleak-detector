/**
 * Content analyzer for KeyLeak Detector.
 * Scans text content for secrets using compiled regex patterns.
 */

import { COMPILED_PATTERNS } from './patterns.js';
import { isFalsePositive, isVendorScript, isCloudStorageSignedUrl, isAzureSasToken, isBrowserInternal, isInfraHeader, isOwnAuthHeader, isBrowserServiceToken, isFirstPartyDomain } from './false-positives.js';
import { confidenceForSeverity, normalizeFinding, redactSnippet } from './reporting.js';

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

function isSupabaseAnonJwt(token) {
  try {
    const payload = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(atob(payload));
    return claims !== null && claims.role === 'anon' && claims.iss === 'supabase';
  } catch {
    return false;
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
  if ((findingType === 'jwt_token' || findingType === 'bearer_token') && isSupabaseAnonJwt(value)) return SUPABASE_ANON_KEY_TEXT;
  return null;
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

  // Skip first-party domains (Google on google.com, AWS on aws.amazon.com, etc.)
  if (isFirstPartyDomain(meta.url || '')) return findings;

  // Skip browser-internal URLs (chrome-extension://, devtools://, etc.)
  if (isBrowserInternal(source) || isBrowserInternal(meta.url || '')) return findings;

  // Skip user's own auth headers (Authorization: Bearer, Cookie)
  if (isOwnAuthHeader(source)) return findings;

  // Skip browser-internal service tokens (Translate, reCAPTCHA, Firebase Auth, etc.)
  if (isBrowserServiceToken(source)) return findings;

  // Skip infrastructure response headers (x-amz-cf-id, cf-ray, x-request-id, etc.)
  if (isInfraHeader(source)) return findings;

  // Skip known third-party vendor scripts (Google Analytics, PostHog, etc.)
  if (isVendorScript(source) || isVendorScript(meta.url || '')) return findings;

  // Skip cloud storage signed/pre-signed URLs (AWS S3, GCS, Azure, R2, etc.)
  if (isCloudStorageSignedUrl('', source, content) || isAzureSasToken(content)) return findings;

  const seen = new Set(); // deduplicate by value

  for (const [name, entry] of Object.entries(COMPILED_PATTERNS)) {
    // Clone regex to reset lastIndex
    const regex = new RegExp(entry.pattern.source, entry.pattern.flags);
    let match;

    while ((match = regex.exec(content)) !== null) {
      // Extract the captured group or full match
      const captureIndex = entry.capture_group || 0;
      const value = (match[captureIndex] || match[1] || match[0]).trim();

      // Checked before dedupe: a rejected occurrence must not hide a later one
      // of the same key that does sit in a Firebase config.
      if (name === 'firebase_client_config' && !inFirebaseConfig(content, match.index, match.index + match[0].length)) continue;

      // Skip duplicates within this content block
      const dedupeKey = `${name}:${value}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      // Skip false positives
      if (entry.min_match_length && value.length < entry.min_match_length) continue;
      // A bare user:password looks like a CSS declaration, so judge the whole URL.
      if (isFalsePositive(name === 'http_basic_auth' ? match[0] : value)) continue;

      // Get a snippet of surrounding context (up to 100 chars each side)
      const start = Math.max(0, match.index - 60);
      const end = Math.min(content.length, match.index + match[0].length + 60);
      let context = content.slice(start, end).replace(/\n/g, ' ');
      if (start > 0) context = '...' + context;
      if (end < content.length) context = context + '...';

      const finding = normalizeFinding({
        type: entry.finding_type || name,
        raw_value: value.slice(0, 1000),
        severity: entry.severity,
        detector_id: entry.detector_id || name,
        category: entry.category || entry.pack || 'leak',
        description: entry.description,
        risk_reason: entry.description,
        remediation: entry.remediation,
        references: entry.references || [],
        validation_status: entry.validation_status || 'lead',
        source,
        // redactValue keeps part of a value and all of a short one, which would show the login.
        ...(name === 'http_basic_auth'
          ? { redacted_value: match[0].replace(value, '[redacted]'), context: context.split(value).join('[redacted]') }
          : { context: redactSnippet(context, value) }),
        timestamp: Date.now(),
        ...meta,
      });

      const findingType = entry.finding_type || name;
      const publicKey = publicByDesignKey(findingType, value, content);
      if (publicKey) {
        finding.severity = 'low';
        finding.confidence = confidenceForSeverity('low', source);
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

      findings.push(finding);

      // Cap at 50 findings per content block to prevent flooding
      if (findings.length >= 50) return findings;
    }
  }

  return findings;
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
