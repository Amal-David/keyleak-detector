import assert from 'node:assert/strict';
import test from 'node:test';

test('scans that finish together on a new page keep every finding, and the report is about the page', async () => {
  const stored = {};
  const listeners = {};
  const register = name => ({ addListener(listener) { listeners[name] = listener; } });
  let reads = 0;
  globalThis.chrome = {
    storage: {
      local: {
        get(key, callback) {
          // Later reads answer sooner, as they may in a real browser.
          setTimeout(() => callback(typeof key === 'string' ? { [key]: stored[key] } : { ...stored }), Math.max(1, 60 - 8 * reads++));
        },
        set(payload, callback) { Object.assign(stored, payload); callback?.(); },
        remove(key, callback) { delete stored[key]; callback?.(); },
      },
    },
    runtime: { onMessage: register('message') },
    tabs: { onUpdated: register('updated'), onRemoved: register('removed') },
    webRequest: { onBeforeSendHeaders: register('before-headers'), onHeadersReceived: register('headers-received') },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
  };
  const send = (message, pageUrl) => new Promise(resolve => {
    listeners.message(
      { ...message, data: { ...message.data, pageUrl } },
      { tab: { id: 7, url: 'https://app.acme.dev/page' } },
      resolve,
    );
  });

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
