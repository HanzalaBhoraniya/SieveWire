// SieveWire Browser Companion MV3 background worker.
// Speaks 4-byte LE length-prefixed JSON via Native Messaging host.

const HOST_NAME = 'com.sievewire.browser_extension_host.nm';
const RECONNECT_DELAY_MS = 5000;
const REQUEST_TIMEOUT_MS = 5000;

let port = null;
let reconnectTimer = null;
let nextRequestSeq = 1;
const pendingRequests = new Map();

let lastState = {
  connected: false,
  isProtectionEnabled: true,
  isFilteringEnabled: true,
  isHttpsFilteringEnabled: true,
  originalCertIssuer: 'Unavailable',
};

function settlePending(requestId, payload) {
  const entry = pendingRequests.get(requestId);
  if (!entry) return false;
  pendingRequests.delete(requestId);
  clearTimeout(entry.timer);
  entry.resolve(payload);
  return true;
}

function failAllPending(reason) {
  for (const [requestId, entry] of pendingRequests.entries()) {
    clearTimeout(entry.timer);
    entry.resolve({ ok: false, error: reason, state: lastState });
    pendingRequests.delete(requestId);
  }
}

function connectHost() {
  if (port) return;
  try {
    const api = typeof browser !== 'undefined' ? browser : chrome;
    port = api.runtime.connectNative(HOST_NAME);

    port.onMessage.addListener((msg) => {
      if (msg && msg.parameters && typeof msg.parameters === 'object') {
        lastState = { ...lastState, ...msg.parameters, connected: true };
      } else {
        lastState = { ...lastState, connected: true };
      }
      const correlationId = msg && (msg.requestId ?? msg.id);
      if (correlationId !== undefined) {
        settlePending(String(correlationId), {
          ok: msg.ok !== false,
          response: msg,
          state: lastState,
        });
      }
    });

    port.onDisconnect.addListener(() => {
      port = null;
      lastState.connected = false;
      failAllPending('host_disconnected');
      clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(connectHost, RECONNECT_DELAY_MS);
    });

    port.postMessage({ id: 'init-1', type: 0, parameters: { apiVersion: '1' } });
  } catch {
    port = null;
    lastState.connected = false;
    failAllPending('connect_failed');
    clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(connectHost, RECONNECT_DELAY_MS);
  }
}

function sendHostCommand(commandType, parameters = {}) {
  return new Promise((resolve) => {
    if (!port) {
      connectHost();
    }
    if (!port) {
      resolve({ ok: false, error: 'host_unavailable', state: lastState });
      return;
    }

    const requestId = `cmd-${Date.now()}-${nextRequestSeq++}`;
    const timer = setTimeout(() => {
      settlePending(requestId, { ok: false, error: 'timeout', state: lastState });
    }, REQUEST_TIMEOUT_MS);

    pendingRequests.set(requestId, { resolve, timer });

    try {
      port.postMessage({ id: requestId, requestId, type: commandType, parameters });
    } catch {
      settlePending(requestId, { ok: false, error: 'post_failed', state: lastState });
    }
  });
}

const api = typeof browser !== 'undefined' ? browser : chrome;
api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.action === 'getState') {
    sendResponse(lastState);
    return true;
  }
  if (msg && typeof msg.commandType === 'number') {
    sendHostCommand(msg.commandType, msg.parameters || {}).then(sendResponse);
    return true;
  }
  return false;
});

connectHost();
