import assert from 'node:assert/strict';
import test from 'node:test';

const PAGE = 'https://app.acme.dev/page';
const KEY = `sk_${'live_'}Q7w4Zx6Cv8Bn0Mq3Lk5Jh7Gf2`;

function fakeChrome({ slowReads = false, native = {} } = {}) {
  const stored = {};
  const listeners = {};
  const register = name => ({ addListener(listener) { listeners[name] = listener; } });
  let reads = 0;
  globalThis.chrome = {
    storage: {
      local: {
        get(key, callback) {
          // Later reads answer sooner, as they may in a real browser.
          setTimeout(() => callback(typeof key === 'string' ? { [key]: stored[key] } : { ...stored }), slowReads ? Math.max(1, 60 - 8 * reads++) : 0);
        },
        set(payload, callback) { Object.assign(stored, payload); callback?.(); },
        remove(key, callback) { delete stored[key]; callback?.(); },
      },
    },
    runtime: {
      onMessage: register('message'),
      sendNativeMessage(_host, _message, callback) { callback(native); },
    },
    tabs: { onUpdated: register('updated'), onRemoved: register('removed') },
    webRequest: {
      onBeforeRequest: register('before-request'),
      onCompleted: register('completed'),
      onErrorOccurred: register('request-error'),
      onBeforeSendHeaders: register('before-headers'),
      onHeadersReceived: register('headers-received'),
    },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
  };
  const send = (message, pageUrl) => new Promise((resolve) => {
    listeners.message(
      { ...message, data: { ...message.data, pageUrl } },
      { tab: { id: 7, url: PAGE } },
      resolve,
    );
  });
  return { listeners, send };
}

test('scans that finish together on a new page keep every finding, and the report is about the page', async () => {
  const { listeners, send } = fakeChrome({ slowReads: true });

  try {
    await import('../service-worker.js?concurrent-scans');
    const keys = ['Q7w', 'E8r', 'T9y', 'U1i', 'P2a'].map(part => `sk_${'live_'}${part}4Zx6Cv8Bn0Mq3Lk5Jh7Gf2`);
    const scan = (key, pageUrl) => send(
      { action: 'analyze_content', data: { content: `x("${key}")`, source: 'Inline Script #1' } }, pageUrl,
    );
    await Promise.all(keys.slice(0, 4).map(key => scan(key, 'https://app.acme.dev/page')));
    await scan(keys[4], 'https://www.youtube.com/embed/1');
    const { findings, report } = await send({ action: 'get_findings' });
    // The YouTube frame is the provider's own page, so its key is not reported.
    assert.deepEqual(findings.map(finding => finding.raw_value).sort(), keys.slice(0, 4).sort());
    assert.equal(report.target, 'https://app.acme.dev/page');
    assert.equal(report.verdict.status, 'BLOCK_SHIP');

    // Following a link from a provider's site: the data belongs to the page it opens.
    const navigation = {
      tabId: 7, type: 'main_frame', initiator: 'https://github.com', statusCode: 200,
      url: `https://app.acme.dev/start?key=${keys[4]}`,
    };
    const headerKey = `${keys[4]}X`;
    await listeners['before-headers']({ ...navigation, requestHeaders: [] });
    await listeners['headers-received']({ ...navigation, responseHeaders: [{ name: 'x-debug', value: headerKey }] });
    await new Promise(resolve => setTimeout(resolve, 100));
    const after = (await send({ action: 'get_findings' })).findings.map(finding => finding.raw_value);
    assert(after.includes(keys[4]) && after.includes(headerKey));
  } finally {
    delete globalThis.chrome;
  }
});

test('findings survive in-app navigation and go when another page loads', async () => {
  const { listeners, send } = fakeChrome();
  const verdict = async () => (await send({ action: 'get_findings' })).report.verdict.status;
  const settle = () => new Promise(resolve => setTimeout(resolve, 30));
  try {
    await import('../service-worker.js?navigation');
    listeners.updated(7, { status: 'loading', url: PAGE });
    await send({ action: 'analyze_content', data: { content: `x("${KEY}")`, source: 'Inline Script #1' } }, PAGE);

    listeners.updated(7, { status: 'loading', url: 'https://app.acme.dev/other' });
    await settle();
    assert.equal(await verdict(), 'BLOCK_SHIP');

    // A download link requests a document but the page stays.
    listeners['before-request']({ tabId: 7, requestId: '1', documentLifecycle: 'active' });
    listeners.completed({ tabId: 7, requestId: '1' });
    await new Promise(resolve => setTimeout(resolve, 1100));
    listeners.updated(7, { status: 'loading', url: PAGE });
    await settle();
    assert.equal(await verdict(), 'BLOCK_SHIP');

    listeners['before-request']({ tabId: 7, requestId: '2', documentLifecycle: 'active' });
    listeners.completed({ tabId: 7, requestId: '2' });
    listeners.updated(7, { status: 'loading' });
    await settle();
    assert.notEqual(await verdict(), 'BLOCK_SHIP');
  } finally {
    delete globalThis.chrome;
  }
});

test('a full scan leak reaches the verdict and every export, and scripts are read fresh', async () => {
  const { send } = fakeChrome({ native: { ok: true, proof: 'b'.repeat(64) } });
  const realFetch = globalThis.fetch;
  const caches = [];
  globalThis.fetch = async (url, options) => {
    if (url.endsWith('/app.js')) {
      caches.push(options.cache);
      return new Response('const a = 1;', { headers: { 'content-type': 'text/javascript' } });
    }
    const payload = url.includes('/healthz')
      ? { status: 'ok', service: 'keyleak-detector' }
      : { findings: [{ id: 'kl_full', type: 'stripe_secret_key', severity: 'critical', detector_id: 'leak.stripe_secret_key', source: 'app.js', evidence: { redacted_value: '[redacted:abc]' } }] };
    return new Response(JSON.stringify(payload));
  };
  try {
    await import('../service-worker.js?full-scan');
    await send({ action: 'analyze_remote_url', data: { url: 'https://app.acme.dev/app.js', captureType: 'external-script' } }, PAGE);
    // An old cached copy would hide a leak added since, or keep reporting a fixed one.
    assert.deepEqual(caches, ['no-cache']);
    const verdict = async () => (await send({ action: 'get_findings', tabId: 7 })).report.verdict.status;
    assert.equal(await verdict(), 'SAFE_TO_SHIP');
    // The guard refuses this address, so the page was not fully checked.
    await send({ action: 'analyze_remote_url', data: { url: 'http://127.0.0.1:5173/main.js', captureType: 'external-script' } }, PAGE);
    assert.equal(await verdict(), 'REVIEW');

    const scan = await send({ action: 'run_full_scan', tabId: 7, url: PAGE });
    assert.equal(scan.ok, true, scan.error);
    assert.equal((await send({ action: 'get_findings', tabId: 7 })).report.verdict.status, 'BLOCK_SHIP');
    for (const format of ['markdown', 'sarif']) {
      assert.match((await send({ action: 'export_report', tabId: 7, format })).content, /stripe_secret_key/);
    }

    await send({ action: 'suppress_finding', tabId: 7, findingId: 'kl_full' });
    await send({ action: 'run_full_scan', tabId: 7, url: PAGE });
    assert.equal((await send({ action: 'get_findings', tabId: 7 })).findings.length, 0);
    await send({ action: 'restore_suppressed' });
    await send({ action: 'run_full_scan', tabId: 7, url: PAGE });
    assert.equal((await send({ action: 'get_findings', tabId: 7 })).findings.length, 1);
  } finally {
    globalThis.fetch = realFetch;
    delete globalThis.chrome;
  }
});
