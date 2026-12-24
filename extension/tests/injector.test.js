import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../injector.js', import.meta.url), 'utf8');

class FakeSocket extends EventTarget {
  static OPEN = 1;
  constructor(url) { super(); this.url = url; }
  send() {}
}

function loadPage(respond = () => new Response('{}')) {
  const captured = [];
  const listeners = [];
  class XMLHttpRequest extends EventTarget { open() {} send() {} }
  const window = {
    fetch: async url => respond(url),
    WebSocket: FakeSocket,
    addEventListener: (type, listener) => { if (type === 'message') listeners.push(listener); },
    postMessage: data => captured.push(data),
  };
  vm.runInNewContext(source, { window, XMLHttpRequest, document: { querySelectorAll: () => [] }, setTimeout: () => {} });
  const setMonitoring = enabled => listeners.forEach(listener => listener({
    source: window, data: { type: '__keyleak_monitoring_control__', enabled },
  }));
  return { window, captured, setMonitoring, settle: () => new Promise(resolve => setTimeout(resolve, 5)) };
}

test('error responses and JSON variants are captured, binary ones are not', async () => {
  for (const [contentType, status, expected] of [
    ['application/json', 500, 1], ['application/problem+json', 403, 1], ['application/x-ndjson', 200, 1],
    ['application/x-javascript', 200, 1], ['image/png', 200, 0],
    ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', 200, 0],
  ]) {
    const page = loadPage(() => new Response('{"a":1}', { status, headers: { 'content-type': contentType } }));
    page.setMonitoring(true);
    await page.window.fetch('https://app.acme.dev/api');
    await page.settle();
    assert.equal(page.captured.length, expected, `${contentType} ${status}`);
  }
});

test('requests made before the pause state is known are read only if monitoring starts', async () => {
  for (const enabled of [true, false]) {
    let bodyReads = 0;
    let cancelled = 0;
    const page = loadPage(() => ({
      status: 200, url: '', headers: new Headers(), clone: () => ({
        text: async () => { bodyReads += 1; return '{}'; }, body: { cancel: async () => { cancelled += 1; } },
      }),
    }));
    await page.window.fetch('https://app.acme.dev/api');
    await page.settle();
    assert.equal(bodyReads, 0);
    page.setMonitoring(enabled);
    await page.settle();
    assert.equal(bodyReads, enabled ? 1 : 0);
    assert.equal(cancelled, enabled ? 0 : 1);
    assert.equal(page.captured.length, enabled ? 1 : 0);
  }
});

test('the WebSocket wrapper keeps subclasses and constants, and captures messages', () => {
  const page = loadPage();
  page.setMonitoring(true);
  class ChatSocket extends page.window.WebSocket { join() { return 'joined'; } }
  const socket = new ChatSocket('wss://app.acme.dev/chat');
  assert.equal(socket.join(), 'joined');
  assert(socket instanceof page.window.WebSocket);
  assert.equal(page.window.WebSocket.OPEN, 1);
  socket.dispatchEvent(new MessageEvent('message', { data: 'hello' }));
  assert.equal(page.captured.at(-1).body, 'hello');
});
