import { SieveWireBridge } from './bridge';
import { MockSieveWireBridge } from './mockBridge';
import { TauriSieveWireBridge } from './tauriBridge';

/**
 * Returns true when running inside a Tauri v2 WebView shell.
 */
export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    Boolean((window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__)
  );
}

/**
 * Select the real Tauri Named Pipe IPC bridge in desktop builds and
 * the localStorage-backed MockSieveWireBridge in browser previews.
 */
export function createSieveWireBridge(): SieveWireBridge {
  return isTauriRuntime() ? new TauriSieveWireBridge() : new MockSieveWireBridge();
}

export const sieveWireBridge: SieveWireBridge = createSieveWireBridge();
