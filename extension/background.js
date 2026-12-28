// SieveWire Browser Companion MV3 background worker.
// Speaks 4-byte LE length-prefixed JSON via Native Messaging host.

const HOST_NAME = 'com.sievewire.browser_extension_host.nm';
const RECONNECT_DELAY_MS = 5000;

let port = null;
let reconnectTimer = null;
let lastState = {
  connected: false,
  isProtectionEnabled: true,
  isFilteringEnabled: true,
  isHttpsFilteringEnabled: true,
  originalCertIssuer: 'Unavailable',
};

function connectHost() {
  if (port) return;
  try {
    const api = typeof browser !== 'undefined' ? browser : chrome;
    port = api.runtime.connectNative(HOST_NAME);
    lastState.connected = true;

    port.onMessage.addListener((msg) => {
      if (msg && msg.parameters && typeof msg.parameters === 'object') {
        lastState = { ...lastState, ...msg.parameters, connected: true };
      }
    });

    port.onDisconnect.addListener(() => {
      port = null;
      lastState.connected = false;
      clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(connectHost, RECONNECT_DELAY_MS);
    });

    port.postMessage({ id: 'init-1', type: 0, parameters: { apiVersion: '1' } });
  } catch {
    port = null;
    lastState.connected = false;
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
      resolve({ ok: false, state: lastState });
      return;
    }
    const id = `cmd-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    try {
      port.postMessage({ id, type: commandType, parameters });
      resolve({ ok: true, state: lastState });
    } catch {
      resolve({ ok: false, state: lastState });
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
