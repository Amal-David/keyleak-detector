/**
 * False positive filtering for KeyLeak Detector.
 * Ported from Python app.py is_false_positive().
 */

const FALSE_POSITIVE_VALUES = new Set([
  'api_key', 'your_api_key', 'example.com', 'test', 'password',
  'secret_key', 'change_this', 'your_password', 'your_secret_key',
  '00000000-0000-0000-0000-000000000000', '1234567890', '0123456789',
  'client_id', 'client_secret', 'access_token', 'refresh_token',
  'bearer', 'basic', 'token', 'key', 'secret', 'undefined', 'null',
  'true', 'false', 'yes', 'no', 'example', 'demo', 'dummy',
  'development', 'staging', 'production', 'localhost', '127.0.0.1',
]);

const CSS_PATTERNS = [
  /^\.[\w-]+$/,
  /^\[_ng[\w-]+\]$/,
  /^[\w-]+\[_ng[\w-]+\]$/,
  /^\{[\w\s,]+\}$/,
  /^[\w-]+:[\w-]+$/,
  /^@[\w-]/,
  /^\d+px$/,
  /^\d+rem$/,
  /^#[0-9a-fA-F]{3,6}$/,
  /^rgb\(/,
  /^rgba\(/,
];

const CSS_KEYWORDS = [
  'cursor:', 'background:', 'margin:', 'padding:', 'font-',
  'color:', 'width:', 'height:',
];

const JS_BUILTINS = [
  'encodeuricomponent', 'decodeuricomponent', 'encodeuri', 'decodeuri',
  'btoa', 'atob', 'settimeout', 'setinterval', 'clearinterval',
  'getelementbyid', 'queryselector', 'queryselectorall', 'addeventlistener',
  'json.parse', 'json.stringify', 'object.keys', 'object.values',
  'array.from', 'array.isarray', 'math.random', 'math.floor',
  'date.now', 'localstorage', 'sessionstorage', 'fetch',
  'xmlhttprequest', 'promise', 'document.cookie', 'window.location',
  'console.log', 'console.error',
];

const PLACEHOLDER_PATTERNS = [
  /\b(?:replace|enter|your|add|insert|set|use)[_\- ]*(?:your|the|this|a)?[_\- ]*(?:api[_-]?key|key|secret|token|password|pwd|credential|id)\b/i,
  /\b(?:YOUR[_-]?)?(API[_-]?KEY|SECRET[_-]?KEY|TOKEN|PASSWORD|PWD|CREDENTIALS?|ID)\b/,
  /\b(?:test|dev|staging|prod|production)[_-](?:key|secret|token|password)\b/i,
  /\b(?:example|sample|dummy|placeholder)[_-](?:key|secret|token|password)\b/i,
];

const PLACEHOLDER_WORDS = ['example', 'placeholder', 'changeme', 'dummy', 'fake'];
const MAX_VALUE_LENGTH = 4096;

function shannonEntropy(value) {
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const share = count / value.length;
    entropy -= share * Math.log2(share);
  }
  return entropy;
}

// Mirrors the last two rules of _is_placeholder in keyleak/local_scanner.py.
function isDocumentationValue(lower) {
  if (PLACEHOLDER_WORDS.some(word => lower.includes(word) && lower.length - word.length < 20)) return true;
  const counts = new Map();
  const alnum = lower.replace(/[^a-z0-9]/g, '');
  for (const char of alnum) counts.set(char, (counts.get(char) || 0) + 1);
  return alnum.length >= 8 && Math.max(...counts.values()) / alnum.length >= 0.5;
}

/**
 * Check if a matched value is likely a false positive.
 * @param {string} value - The matched secret value
 * @param {Object} detector - The pattern entry that matched
 * @returns {boolean} true if false positive
 */
export function isFalsePositive(value, { id, severity = '', min_match_length = 0, min_entropy = 0, provider_token = false } = {}) {
  if (!value || typeof value !== 'string') return true;
  value = value.trim();
  // Short values are mostly minified code, unless the pattern itself is specific.
  const minLength = severity === 'critical' ? min_match_length : Math.max(min_match_length, 10);
  if (value.length < minLength || value.length > MAX_VALUE_LENGTH) return true;

  const lower = value.toLowerCase();

  // Known false positive values — only match if the value IS the false positive
  // (not just contains it as a substring, which would catch real keys like AKIA...1234567890...)
  if (FALSE_POSITIVE_VALUES.has(lower)) return true;
  if (isDocumentationValue(lower)) return true;
  if (min_entropy && shannonEntropy(value) < min_entropy) return true;

  // A provider's key format is proof enough: the rules below judge the shape of
  // free text and would drop, for example, any random key that contains "atob".
  if (provider_token) return false;
  if (id === 'bearer_token' && /^(?:public[_-]|publishable[_-]|pk_|client_id_|client-id-)/i.test(value)) return true;

  // Too few unique characters. One-time codes are shorter than this can judge.
  if (value.length >= 10 && (/^\d+$/.test(value) || /^[a-zA-Z]+$/.test(value))) {
    if (new Set(value).size < 5) return true;
  }

  // CSS patterns
  for (const re of CSS_PATTERNS) {
    if (re.test(value)) return true;
  }
  for (const kw of CSS_KEYWORDS) {
    if (lower.includes(kw)) return true;
  }

  // JS builtins
  const normalized = lower.replace(/[_-]/g, '');
  for (const builtin of JS_BUILTINS) {
    if (normalized.includes(builtin)) return true;
  }

  // Placeholder patterns
  for (const re of PLACEHOLDER_PATTERNS) {
    if (re.test(value)) return true;
  }

  // Repeating digits
  if (/^(\d)\1{3,}$/.test(value)) return true;

  // Hex colors
  if (/^#[0-9a-fA-F]{3,8}$/.test(value)) return true;

  // IP addresses in reserved ranges
  const ipMatch = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipMatch) {
    const first = parseInt(ipMatch[1], 10);
    if ([0, 10, 127, 169, 172, 192, 224, 240, 255].includes(first)) return true;
  }

  // Base64-encoded short values (common in minified JS, not secrets)
  // Exclude values with path separators (like /users/123456)
  if (/^[A-Za-z0-9+/]{10,}={0,2}$/.test(value) && value.length < 20 && !value.includes('/')) return true;

  // Version strings and semver
  if (/^\d+\.\d+\.\d+/.test(value)) return true;

  // UUIDs (not secrets — identifiers)
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return true;

  // Package names / npm scoped packages
  if (/^@[a-z0-9-]+\/[a-z0-9-]+$/.test(lower)) return true;

  // Common minified JS operator sequences matched by broad detectors
  if (/^(?:delete|select|update|insert)\s+[a-z]\.[_$a-z]/i.test(value) && value.length < 40) return true;

  // JWT-shaped strings that are actually just base64 config blobs (too short to be real JWTs)
  if (/^eyJ/.test(value) && value.length < 50) return true;

  return false;
}

/**
 * Check if a finding source is a browser-internal or extension-internal URL.
 * @param {string} source
 * @returns {boolean}
 */
export function isBrowserInternal(source) {
  if (!source) return false;
  const s = String(source).toLowerCase();
  return s.startsWith('chrome-extension://') ||
         s.startsWith('chrome://') ||
         s.startsWith('moz-extension://') ||
         s.startsWith('about:') ||
         s.startsWith('edge://') ||
         s.startsWith('brave://') ||
         s.includes('devtools://');
}

const VENDOR_SCRIPT_DOMAINS = [
  'google-analytics.com',
  'googletagmanager.com',
  'googleapis.com',
  'gstatic.com',
  'maps.google.com',
  'posthog.com',
  'cdn.segment.com',
  'cdn.mxpnl.com',
  'js.intercomcdn.com',
  'widget.intercom.io',
  'js.stripe.com',
  'cdn.amplitude.com',
  'cdn.heapanalytics.com',
  'static.hotjar.com',
  'plausible.io',
  'cdn.lr-intake.com',
  'cdn.rudderlabs.com',
  'cdn.cookielaw.org',
  'js.hs-scripts.com',
  'js.hs-analytics.net',
  'connect.facebook.net',
  'snap.licdn.com',
  'static.ads-twitter.com',
  'bat.bing.com',
  'cdn.datadog-static.com',
  'browser-intake-datadoghq.com',
  'cdn.pendo.io',
  'js.sentry-cdn.com',
  'cdn.logrocket.io',
  'cdn.mouseflow.com',
  'static.cloudflareinsights.com',
  'challenges.cloudflare.com',
  'cdn.optimizely.com',
  'cdn.launchdarkly.com',
  'js.driftt.com',
  'widget.freshdesk.com',
  'js.chargebee.com',
  'js.recurly.com',
  'js.braintreegateway.com',
  'checkout.razorpay.com',
  'cdn.paddle.com',
  // Public CDNs serving open-source libraries
  'cdn.jsdelivr.net',
  'unpkg.com',
  'cdnjs.cloudflare.com',
  'esm.sh',
  'esm.run',
  'cdn.skypack.dev',
  'ga.jspm.io',
  'jspm.dev',
  'deno.land',
  // Framework-specific CDNs
  'code.jquery.com',
  'cdn.tailwindcss.com',
  'cdn.shopify.com',
  // Error tracking / monitoring
  'js.bugsnag.com',
  'cdn.rollbar.com',
  'browser.sentry-cdn.com',
  // Chat / support widgets
  'cdn.zendesk.com',
  'embed.tawk.to',
  'static.zdassets.com',
  'widget.crisp.chat',
  'client.crisp.chat',
  // HubSpot
  'js.hscollectedforms.net',
  'js.hsforms.net',
  'js.hubspot.com',
  'js.hs-banner.com',
  'js.usemessages.com',
  // Widget / embed CDNs
  'elfsightcdn.com',
  'static.elfsight.com',
  'cdn.embedly.com',
  'platform.twitter.com',
  'platform.instagram.com',
  'connect.facebook.net',
  'apis.google.com',
  'www.youtube.com',
  'player.vimeo.com',
  'fast.wistia.com',
  // CMS / site builder
  'assets.squarespace.com',
  'static.parastorage.com',
  'static.wixstatic.com',
  'cdn.webflow.com',
  // Consent / cookie managers
  'cdn.cookiebot.com',
  'consent.cookiebot.com',
  'cdn.iubenda.com',
  'cdn.onetrust.com',
];

// Hosts where anyone can publish: a page or bundle here is the user's own, even
// when the parent domain belongs to a provider in the lists below.
const TENANT_HOSTS = ['storage.googleapis.com', 'firebasestorage.googleapis.com'];

export function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (_error) {
    return '';
  }
}

function hostIn(host, domains) {
  return domains.some(domain => host === domain || host.endsWith(`.${domain}`));
}

// Infrastructure response headers whose values look like secrets but aren't.
// CloudFront x-amz-cf-id often starts with HF_ (matches HuggingFace regex),
// cf-ray contains hex tokens, x-request-id contains UUIDs, etc.
const INFRA_HEADERS = new Set([
  'x-amz-cf-id', 'x-amz-cf-pop', 'x-amz-request-id', 'x-amz-id-2',
  'x-cache', 'x-served-by', 'x-timer', 'x-request-id', 'x-trace-id',
  'x-cloud-trace-context', 'x-b3-traceid', 'x-b3-spanid',
  'cf-ray', 'cf-cache-status', 'cf-request-id',
  'x-vercel-id', 'x-vercel-cache',
  'x-fly-request-id', 'x-render-origin-server',
  'x-powered-by', 'server', 'via', 'x-cdn',
  'nel', 'report-to', 'reporting-endpoints',
  'x-nf-request-id',
  'etag', 'x-correlation-id',
]);

function headerName(source) {
  return /header \(([^)]+)\)$/i.exec(String(source || ''))?.[1].toLowerCase() || '';
}

/** Headers that normally carry the visitor's own session. */
export function isSessionHeader(source) {
  return ['authorization', 'proxy-authorization', 'cookie', 'set-cookie'].includes(headerName(source));
}

/**
 * Check if a finding is from a browser-internal service token.
 * Browser features (translate, sync, extensions) store short-lived
 * JWTs in localStorage that are not user secrets.
 */
// First-party domains: when browsing these sites, ALL findings are
// suppressed because any keys/tokens found are the provider's own
// credentials used internally — not third-party leaks.
const FIRST_PARTY_DOMAINS = [
  // Google
  'google.com',
  'googleapis.com', 'gstatic.com', 'googlevideo.com',
  'youtube.com', 'youtu.be', 'ytimg.com', 'yt.be',
  'gmail.com', 'googlemail.com', 'inbox.google.com',
  'google-analytics.com', 'googletagmanager.com', 'googlesyndication.com',
  'googleadservices.com', 'doubleclick.net', 'google.cloud',
  'firebase.google.com',
  'chromium.org', 'android.com', 'withgoogle.com', 'googleblog.com',
  'googledomains.com', 'registry.google', 'abc.xyz',
  'waze.com', 'blogger.com',

  // Microsoft / Azure
  'microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com',
  'office.com', 'office365.com', 'sharepoint.com', 'onedrive.com',
  'azure.com', 'azure.net',
  'windowsazure.com', 'msftauth.net', 'msauth.net',
  'bing.com', 'msn.com', 'skype.com', 'teams.microsoft.com',
  'visualstudio.com', 'dev.azure.com', 'github.com',
  'npmjs.com', 'npmjs.org', 'linkedin.com', 'linkedin.cn',
  'xbox.com', 'minecraft.net', 'mojang.com',
  'copilot.microsoft.com', 'oai.azure.com',
  'portal.azure.com', 'management.azure.com',

  // Amazon / AWS
  'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.co.jp', 'amazon.in',
  'aws.amazon.com', 'console.aws.amazon.com',
  'awsstatic.com', 'awsapps.com',
  'twitch.tv', 'twitchcdn.net', 'audible.com', 'alexa.com',
  'primevideo.com', 'aboutamazon.com',

  // Apple
  'apple.com', 'icloud.com', 'me.com', 'mac.com',
  'mzstatic.com', 'apple-dns.net', 'cdn-apple.com',
  'developer.apple.com', 'apps.apple.com', 'testflight.apple.com',

  // Meta / Facebook
  'facebook.com', 'fb.com', 'fbcdn.net', 'fbsbx.com',
  'instagram.com', 'cdninstagram.com',
  'whatsapp.com', 'whatsapp.net',
  'messenger.com', 'threads.net',
  'meta.com', 'oculus.com', 'workplace.com',

  // OpenAI
  'openai.com', 'chatgpt.com', 'oaiusercontent.com',
  'platform.openai.com', 'api.openai.com',

  // Anthropic
  'anthropic.com', 'claude.ai', 'console.anthropic.com',

  // Stripe
  'stripe.com', 'stripe.network', 'stripecdn.com',
  'dashboard.stripe.com', 'js.stripe.com',

  // Cloudflare
  'cloudflare.com', 'cloudflareinsights.com',
  'cloudflarestream.com', 'cloudflare-dns.com',
  'dash.cloudflare.com', 'one.dash.cloudflare.com',

  // Vercel / Next.js
  'vercel.com', 'nextjs.org',

  // Netlify
  'netlify.com', 'netlifyglobal.com',

  // Supabase
  'supabase.com', 'supabase.io',

  // Firebase (standalone)
  'firebase.com',

  // Datadog / Monitoring
  'datadoghq.com', 'datadoghq.eu', 'ddog-gov.com',

  // Sentry
  'sentry.io', 'sentry-cdn.com',

  // Atlassian
  'atlassian.com', 'atlassian.net', 'bitbucket.org', 'trello.com',
  'jira.com', 'confluence.com', 'statuspage.io',

  // Salesforce
  'salesforce.com', 'force.com', 'sfdc.net', 'lightning.force.com',
  'heroku.com',

  // Twilio / SendGrid
  'twilio.com', 'sendgrid.com', 'sendgrid.net',

  // Slack
  'slack.com', 'slack-edge.com', 'slack-msgs.com',

  // HubSpot
  'hubspot.com', 'hubapi.com', 'hs-analytics.net', 'hsforms.net',

  // Notion
  'notion.so', 'notion-static.com',

  // Figma
  'figma.com', 'figmacdn.com',

  // GitLab
  'gitlab.com',

  // DigitalOcean
  'digitalocean.com',

  // MongoDB
  'mongodb.com',

  // Redis
  'redis.io', 'redis.com', 'redislabs.com',

  // PlanetScale
  'planetscale.com',

  // Neon
  'neon.tech',

  // Auth providers
  'auth0.com', 'okta.com', 'clerk.com', 'clerk.dev',
  'stytch.com', 'kinde.com', 'descope.com',

  // Payment providers
  'paypal.com', 'braintreegateway.com', 'braintree-api.com',
  'razorpay.com', 'chargebee.com', 'recurly.com', 'paddle.com',
  'gocardless.com', 'adyen.com', 'mollie.com',

  // CI/CD
  'circleci.com', 'travis-ci.com', 'travis-ci.org',
  'semaphoreci.com', 'buildkite.com',

  // Misc major platforms
  'twitter.com', 'x.com', 't.co',
  'reddit.com', 'redditstatic.com',
  'discord.com', 'discord.gg', 'discordapp.com',
  'spotify.com', 'scdn.co',
  'zoom.us', 'zoom.com',
  'dropbox.com', 'dropboxapi.com',
  'box.com', 'boxcdn.net',
  'airtable.com',
  'linear.app',
  'retool.com',
  'vercel.com',
  'render.com',
  'fly.io',
  'deno.com', 'deno.land',
  'bun.sh',
  'docker.com', 'docker.io',
  'hashicorp.com', 'terraform.io', 'vagrantup.com',
  'pagerduty.com',
  'launchdarkly.com',
  'segment.com', 'segment.io',
  'mixpanel.com',
  'amplitude.com',
  'heap.io', 'heapanalytics.com',
  'fullstory.com',
  'hotjar.com',
  'intercom.com', 'intercom.io',
  'zendesk.com', 'zdassets.com',
  'freshdesk.com', 'freshworks.com',
  'crisp.chat',
  'tawk.to',
  'hubspot.com',
  'mailchimp.com', 'mailchimp.co',
  'sendgrid.com',
  'postmarkapp.com',
  'mailtrap.io',
  'resend.com',
  'plausible.io',
  'pirsch.io',
  'fathom.com',
  'simpleanalytics.com',
];

const GOOGLE_COUNTRY_HOST = /(?:^|\.)google\.(?:com?\.)?[a-z]{2,3}$/;

/**
 * Check if a URL belongs to a provider whose own keys on its own pages are
 * not leaked credentials.
 */
export function isFirstPartyDomain(url) {
  const host = hostOf(url);
  return Boolean(host) && !hostIn(host, TENANT_HOSTS)
    && (GOOGLE_COUNTRY_HOST.test(host) || hostIn(host, FIRST_PARTY_DOMAINS));
}

export function isBrowserServiceToken(source) {
  const s = String(source || '').toLowerCase();
  return s.startsWith('browser storage')
    && ['translate', 'cognitiveservices', '_grecaptcha', 'firebaseinstallations', 'firebase:authuser',
      '__clerk', 'auth0', 'supabase.auth.token'].some(name => s.includes(name));
}

export function isInfraHeader(source) {
  return INFRA_HEADERS.has(headerName(source));
}

/**
 * Check if a script URL is a known third-party vendor's. Keys in vendor CDN
 * scripts are the vendor's own, not user-leaked secrets.
 */
export function isVendorScript(url) {
  const host = hostOf(url);
  // jsDelivr's /gh/ paths serve any GitHub repository.
  if (host === 'cdn.jsdelivr.net' && new URL(url).pathname.startsWith('/gh/')) return false;
  return Boolean(host) && !hostIn(host, TENANT_HOSTS) && hostIn(host, VENDOR_SCRIPT_DOMAINS);
}

// Signed storage links (S3, GCS, Azure SAS, CloudFront and compatible services)
// carry a time-limited credential for one object and are meant to be shared.
// Only the signing parameters are: a key in another parameter is a leak.
const SIGNING_PARAMETER = /(?:[?&;]|u0026)(?:x-amz-(?:credential|signature|security-token)|x-goog-(?:credential|signature)|awsaccesskeyid|googleaccessid|key-pair-id|signature|sig)=[^&;\s"'`<>\\]*$/i;

/** Check if the match at `index` sits in a signing parameter of a URL. */
export function isSigningParameter(content, index) {
  return SIGNING_PARAMETER.test(content.slice(Math.max(0, index - 2048), index));
}

// Mirrors _is_placeholder_url_login and _is_local_dev_url in keyleak/local_scanner.py.
const LOCAL_URL = /:\/\/(?:[^@/\s]+@)?(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal|[a-z0-9-]+\.(?:local|test|localhost|lan|invalid))(?::\d+)?(?:[/?#]|$)/i;
const URL_LOGIN = /:\/\/([^:@/\s]*):([^@\s]+)@([a-z0-9.-]+|\[[0-9a-f:.]+\])/i;
const TEMPLATED_PASSWORD = /\$\{|\$\(|\{\{|^\$\w+$|^\{.*\}$|^<.*>$|^%\w+%$|%[sd]|^\*+$|^\[.*\]$|^\.{3,}$/;
const DOCUMENTATION_HOST = /(?:^|\.)example(?:\.(?:com|org|net))?$/i;
const DEFAULT_PASSWORDS = new Set([
  'postgres', 'postgresql', 'root', 'password', 'pass', 'passwd', 'changeme', 'change-me', 'dev', 'test',
  'testing', 'admin', 'default', 'secret', 'example', 'placeholder', 'token',
  'hunter2', 'posthog', 'prisma', 'hatchet', 'convex', 'supabase', 'redis', 'mysql', 'mongodb',
  'mongo', 'rabbitmq', 'kafka', 'minio', 'elastic', 'elasticsearch', 'clickhouse', 'temporal',
  'appuser', 'app', 'user', 'service', 'ci', 'ci-user', 'ci_user',
]);

export function isPlaceholderUrl(text) {
  if (LOCAL_URL.test(text)) return true;
  const login = URL_LOGIN.exec(text);
  if (!login) return false;
  const [, user, password, host] = login;
  if (!/^https?:/i.test(text) && /(?:[_-](?:password|pass|pwd|secret)|_credential)$/i.test(password)) return true;
  return LOCAL_URL.test(login[0]) || DOCUMENTATION_HOST.test(host) || TEMPLATED_PASSWORD.test(password)
    || DEFAULT_PASSWORDS.has(password.toLowerCase()) || user.toLowerCase() === password.toLowerCase()
    || isDocumentationValue(password.toLowerCase());
}
