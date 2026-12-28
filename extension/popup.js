const api = typeof browser !== 'undefined' ? browser : chrome;

let currentUrl = '';
let siteEnabled = true;
let globalEnabled = true;

function updateUi(state) {
  const badge = document.getElementById('status-badge');
  const httpsEl = document.getElementById('https-state');
  const hostEl = document.getElementById('host-state');

  if (state) {
    globalEnabled = state.isProtectionEnabled !== false;
    siteEnabled = state.isFilteringEnabled !== false;
    httpsEl.textContent = state.isHttpsFilteringEnabled === false ? 'Off' : 'On';
    hostEl.textContent = state.connected ? 'Connected' : 'Waiting (5s retry)';
  }

  badge.textContent = globalEnabled && siteEnabled ? 'Active' : 'Paused';
  badge.className = globalEnabled && siteEnabled ? 'badge' : 'badge off';
}

function send(commandType, parameters = {}) {
  api.runtime.sendMessage({ commandType, parameters }, (res) => {
    if (res && res.state) updateUi(res.state);
  });
}

api.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const tab = tabs && tabs[0];
  currentUrl = (tab && tab.url) || '';
  let host = '—';
  try {
    host = currentUrl ? new URL(currentUrl).host : '—';
  } catch {
    host = '—';
  }
  document.getElementById('site-host').textContent = host;
  api.runtime.sendMessage({ action: 'getState' }, updateUi);
});

document.getElementById('btn-pause').addEventListener('click', () => {
  send(5, { url: currentUrl, timeout: 30 });
});
document.getElementById('btn-toggle-site').addEventListener('click', () => {
  siteEnabled = !siteEnabled;
  send(4, { url: currentUrl, isEnabled: siteEnabled, isHttpsEnabled: siteEnabled });
  updateUi();
});
document.getElementById('btn-toggle-global').addEventListener('click', () => {
  globalEnabled = !globalEnabled;
  send(2, { isEnabled: globalEnabled });
  updateUi();
});
document.getElementById('btn-log').addEventListener('click', () => send(11));
document.getElementById('btn-settings').addEventListener('click', () => send(12));
document.getElementById('btn-cert').addEventListener('click', () => {
  if (!currentUrl) return;
  try {
    const u = new URL(currentUrl);
    if (!u.hostname) return;
    const port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
    send(9, { domain: u.hostname, port });
  } catch {
    // Ignore non-HTTP(S) browser internal URLs.
  }
});
