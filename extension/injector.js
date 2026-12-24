/**
 * MAIN world injector for KeyLeak Detector.
 * Monkey-patches fetch() and XMLHttpRequest to intercept response bodies.
 * Sends intercepted data back to the content script via window.postMessage.
 *
 * This runs in the page's JS context (MAIN world) at document_start.
 */

(function () {
  'use strict';

  const MSG_TYPE = '__keyleak_intercepted__';
  const CONTROL_TYPE = '__keyleak_monitoring_control__';
  const MAX_BODY_SIZE = 2 * 1024 * 1024; // 2MB limit
  const MAX_EARLY_CAPTURES = 50;
  const EARLY_CAPTURE_MS = 5000;
  let monitoringEnabled = false;
  // The page's first requests run before the extension has said whether this
  // site is paused. Their captures wait here: no body is read unless monitoring
  // starts, and they are dropped if it does not.
  let earlyCaptures = [];
  setTimeout(dropEarlyCaptures, EARLY_CAPTURE_MS);

  window.addEventListener('message', (event) => {
    if ((event.source !== window && event.source !== window.parent) || event.data?.type !== CONTROL_TYPE) return;
    monitoringEnabled = event.data.enabled === true;
    if (monitoringEnabled) {
      const held = earlyCaptures || [];
      earlyCaptures = null;
      held.forEach(({ capture }) => whenMonitoring(capture));
    } else {
      dropEarlyCaptures();
    }
  });

  function dropEarlyCaptures() {
    const held = earlyCaptures || [];
    earlyCaptures = null;
    held.forEach(({ discard }) => discard());
  }

  function whenMonitoring(capture, discard = () => {}) {
    if (!monitoringEnabled) {
      if (earlyCaptures && earlyCaptures.length < MAX_EARLY_CAPTURES) earlyCaptures.push({ capture, discard });
      else discard();
      return;
    }
    try {
      capture();
    } catch (e) {
      // Never break the page
    }
  }

  // Skip non-text content types
  function isTextContent(contentType) {
    if (!contentType) return true; // assume text if unknown
    return /^\s*text\/|[/+.-](?:x-)?(?:nd)?(?:json|xml|javascript|ecmascript)\b|x-www-form-urlencoded/i.test(contentType);
  }

  function scanMessageBody(source, url, body, contentType = 'text/plain', metadata = {}) {
    if (typeof body !== 'string') return;
    if (!body || body.length >= MAX_BODY_SIZE) return;
    sendToContentScript({
      source,
      url,
      status: 200,
      contentType,
      body: body.slice(0, MAX_BODY_SIZE),
      headers: [],
      captureType: source,
      ...metadata,
    });
  }

  function sendToContentScript(data) {
    if (!monitoringEnabled) return;
    try {
      window.postMessage({ type: MSG_TYPE, ...data }, '*');
    } catch (e) {
      // Silently fail — don't break the page
    }
  }

  function isConvexSyncUrl(rawUrl) {
    try {
      const parsed = new URL(String(rawUrl || ''));
      return parsed.protocol === 'wss:'
        && /^[a-z0-9](?:[a-z0-9-]{1,62}[a-z0-9])?\.convex\.cloud$/i.test(parsed.hostname)
        && /\/api\/[^/]+\/sync$/.test(parsed.pathname);
    } catch (_error) {
      return false;
    }
  }

  function newConnectionId() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
  }

  // --- Patch fetch() ---
  const originalFetch = window.fetch;
  window.fetch = async function (...args) {
    const response = await originalFetch.apply(this, args);

    try {
      if (!monitoringEnabled && !earlyCaptures) return response;
      const url = response.url || String(args[0]?.url || args[0] || '');
      const contentType = response.headers.get('content-type') || '';

      if (isTextContent(contentType)) {
        // Clone to avoid consuming the body
        const clone = response.clone();
        whenMonitoring(() => clone.text().then(body => {
          if (body && body.length > 0 && body.length < MAX_BODY_SIZE) {
            sendToContentScript({
              source: 'fetch',
              url,
              status: response.status,
              contentType,
              body: body.slice(0, MAX_BODY_SIZE),
              headers: [...response.headers.entries()].map(([n, v]) => ({ name: n, value: v })),
            });
          }
        }).catch(() => {}), () => {
          // An unread clone buffers the page's body and blocks its cancel().
          clone.body?.cancel().catch(() => {});
        });
      }
    } catch (e) {
      // Never break the page
    }

    return response;
  };

  // --- Patch XMLHttpRequest ---
  const originalXHROpen = XMLHttpRequest.prototype.open;
  const originalXHRSend = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function (method, url, ...rest) {
    this.__keyleak_url = url;
    this.__keyleak_method = method;
    return originalXHROpen.call(this, method, url, ...rest);
  };

  XMLHttpRequest.prototype.send = function (...args) {
    this.addEventListener('load', () => whenMonitoring(() => {
      const contentType = this.getResponseHeader('content-type') || '';
      const readable = ['', 'text', 'json'].includes(this.responseType);
      if (readable && isTextContent(contentType)) {
        const body = this.responseType === 'json' ? JSON.stringify(this.response) : this.responseText;
        if (body && body.length > 0 && body.length < MAX_BODY_SIZE) {
          sendToContentScript({
            source: 'xhr',
            url: this.responseURL || String(this.__keyleak_url || ''),
            status: this.status,
            contentType,
            body: body.slice(0, MAX_BODY_SIZE),
            headers: (this.getAllResponseHeaders() || '').split('\r\n')
              .filter(Boolean)
              .map(line => {
                const idx = line.indexOf(':');
                return { name: line.slice(0, idx).trim(), value: line.slice(idx + 1).trim() };
              }),
          });
        }
      }
    }));
    return originalXHRSend.apply(this, args);
  };

  // --- Patch WebSocket messages ---
  const OriginalWebSocket = window.WebSocket;
  if (OriginalWebSocket) {
    // A proxy keeps the constructor, its constants and subclassing intact.
    window.WebSocket = new Proxy(OriginalWebSocket, { construct(target, args, newTarget) {
      const socket = Reflect.construct(target, args, newTarget);
      const socketUrl = socket.url;
      const isConvex = isConvexSyncUrl(socketUrl);
      const connectionId = isConvex ? newConnectionId() : '';
      let convexAuthenticated = false;
      const originalSend = socket.send;
      if (isConvex) socket.send = function (data) {
        if (!monitoringEnabled) return originalSend.call(this, data);
        if (typeof data === 'string' && data.length < MAX_BODY_SIZE) {
          try {
            const message = JSON.parse(data);
            if (message?.type === 'Authenticate') {
              convexAuthenticated = message.tokenType !== 'None';
              sendToContentScript({
                source: 'convex-client',
                url: socketUrl,
                status: 0,
                contentType: 'application/json',
                body: JSON.stringify({
                  type: 'Authenticate',
                  authenticated: convexAuthenticated,
                }),
                headers: [],
                captureType: 'convex-client',
                connectionId,
              });
            } else if (message?.type === 'ModifyQuerySet') {
              const modifications = (message.modifications || []).flatMap(modification => {
                if (modification?.type === 'Remove' && Number.isInteger(modification.queryId)) {
                  return [{ type: 'Remove', queryId: modification.queryId }];
                }
                if (
                  modification?.type === 'Add'
                  && Number.isInteger(modification.queryId)
                  && typeof modification.udfPath === 'string'
                ) {
                  return [{
                    type: 'Add',
                    queryId: modification.queryId,
                    udfPath: modification.udfPath.slice(0, 240),
                  }];
                }
                return [];
              });
              if (modifications.length > 0) {
                sendToContentScript({
                  source: 'convex-client',
                  url: socketUrl,
                  status: 0,
                  contentType: 'application/json',
                  body: JSON.stringify({
                    type: 'ModifyQuerySet',
                    authenticated: convexAuthenticated,
                    modifications,
                  }),
                  headers: [],
                  captureType: 'convex-client',
                  connectionId,
                });
              }
            }
          } catch (_error) {
            // Ignore malformed or future protocol messages without affecting the page.
          }
        }
        return originalSend.call(this, data);
      };
      socket.addEventListener('message', event => whenMonitoring(() => scanMessageBody(
        'websocket',
        socketUrl,
        event.data,
        'text/plain',
        isConvex ? { connectionId } : {},
      )));
      return socket;
    } });
  }

  // --- Patch EventSource/SSE messages ---
  const OriginalEventSource = window.EventSource;
  if (OriginalEventSource) {
    window.EventSource = new Proxy(OriginalEventSource, { construct(target, args, newTarget) {
      const stream = Reflect.construct(target, args, newTarget);
      stream.addEventListener('message', event => whenMonitoring(
        () => scanMessageBody('eventstream', stream.url, event.data, 'text/event-stream'),
      ));
      return stream;
    } });
  }

  // --- Track worker script URLs so the extension can fetch/scan worker bundles ---
  const OriginalWorker = window.Worker;
  if (OriginalWorker) {
    window.Worker = new Proxy(OriginalWorker, { construct(target, args, newTarget) {
      try {
        sendToContentScript({
          source: 'worker-script',
          url: String(args[0] || ''),
          status: 0,
          contentType: 'application/javascript',
          body: '',
          headers: [],
          captureType: 'worker-script',
        });
      } catch (e) {
        // Never break the page.
      }
      return Reflect.construct(target, args, newTarget);
    } });
  }

  // --- Frontend library version scan (retire.js-style) ---
  // Reads runtime version globals first, then falls back to parsing the version
  // out of <script src> filenames for libraries not exposed as globals. Runs in
  // the MAIN world because globals like window.jQuery are not visible to the
  // isolated content script. The version -> CVE matching happens in the service
  // worker (lib/library-cves.js); here we only collect raw (name, version).
  function scanLibraries() {
    var libs = [];
    try {
      if (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) {
        libs.push({ name: 'jquery', version: window.jQuery.fn.jquery, source: 'global' });
      } else if (window.$ && window.$.fn && window.$.fn.jquery) {
        libs.push({ name: 'jquery', version: window.$.fn.jquery, source: 'global' });
      }
      if (window.bootstrap && (window.bootstrap.Tooltip || window.bootstrap.Alert)) {
        libs.push({ name: 'bootstrap', version: (window.bootstrap.Tooltip || window.bootstrap.Alert).VERSION, source: 'global' });
      } else if (window.jQuery && window.jQuery.fn && window.jQuery.fn.tooltip && window.jQuery.fn.tooltip.Constructor) {
        // Bootstrap 4 registers as a jQuery plugin exposing Constructor.VERSION.
        libs.push({ name: 'bootstrap', version: window.jQuery.fn.tooltip.Constructor.VERSION, source: 'global' });
      }
      if (window.React && window.React.version) {
        libs.push({ name: 'react', version: window.React.version, source: 'global' });
      }
      if (window.Vue && window.Vue.version) {
        libs.push({ name: 'vue', version: window.Vue.version, source: 'global' });
      }
      if (window.angular && typeof window.angular.version === 'object' && window.angular.version.full) {
        libs.push({ name: 'angular', version: window.angular.version.full, source: 'global' });
      }
      var SRC_RE = [
        ['jquery', /jquery[-.]?(\d+\.\d+\.\d+)/i],
        ['bootstrap', /bootstrap[-.]?(\d+\.\d+\.\d+)/i],
        ['angular', /angular[-.]?(\d+\.\d+\.\d+)/i],
      ];
      var srcs = document.querySelectorAll('script[src]');
      for (var i = 0; i < srcs.length; i++) {
        var src = srcs[i].src || '';
        for (var j = 0; j < SRC_RE.length; j++) {
          var m = SRC_RE[j][1].exec(src);
          if (m) libs.push({ name: SRC_RE[j][0], version: m[1], source: 'script-url', url: src });
        }
      }
    } catch (_err) {
      // Swallow — best-effort enumeration, never break the page.
    }

    if (libs.length > 0) {
      try {
        window.postMessage({ type: MSG_TYPE, captureType: 'libraries', libraries: libs }, '*');
      } catch (_e) {
        // Silently fail.
      }
    }
  }

  // Libraries register after document_start, so scan on load and once more a few
  // seconds later to catch lazily-loaded bundles. Duplicate findings dedupe by id.
  if (document.readyState === 'complete') {
    scanLibraries();
  } else {
    window.addEventListener('load', scanLibraries);
  }
  setTimeout(scanLibraries, 3000);
})();
