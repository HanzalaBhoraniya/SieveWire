export function isValidHttpsUrl(raw: string): boolean {
  try {
    const u = new URL(raw.trim());
    return u.protocol === 'https:' && Boolean(u.hostname);
  } catch {
    return false;
  }
}

export function isValidIpAddress(raw: string): boolean {
  const s = raw.trim();
  if (!s) return true; // blank is valid default

  const isValidIpv4 = (addr: string): boolean => {
    const parts = addr.split('.');
    if (parts.length !== 4) return false;
    return parts.every((p) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(p));
  };

  if (isValidIpv4(s)) return true;

  // Strict RFC 4291 IPv6 validator (allows at most one '::' and optional trailing IPv4).
  if (!s.includes(':')) return false;
  if (s.includes(':::')) return false;

  const doubleColonParts = s.split('::');
  if (doubleColonParts.length > 2) return false;

  const hasCompression = doubleColonParts.length === 2;
  const leftGroups = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const rightGroups = hasCompression && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

  const isHextet = (g: string): boolean => /^[0-9a-fA-F]{1,4}$/.test(g);

  // Check optional embedded IPv4 in the final position (e.g. ::ffff:192.0.2.1).
  let ipv4Tail = false;
  if (hasCompression && rightGroups.length > 0 && rightGroups[rightGroups.length - 1].includes('.')) {
    if (!isValidIpv4(rightGroups.pop()!)) return false;
    ipv4Tail = true;
  } else if (!hasCompression && leftGroups.length > 0 && leftGroups[leftGroups.length - 1].includes('.')) {
    if (!isValidIpv4(leftGroups.pop()!)) return false;
    ipv4Tail = true;
  }

  if (!leftGroups.every(isHextet) || !rightGroups.every(isHextet)) return false;

  const totalGroups = leftGroups.length + rightGroups.length + (ipv4Tail ? 2 : 0);
  if (hasCompression) {
    return totalGroups < 8;
  }
  return totalGroups === 8;
}

export function isValidDnsUpstream(
  address: string,
  protocol: 'System' | 'Plain' | 'DoH' | 'DoT' | 'DoQ' | 'DNSCrypt'
): { valid: boolean; error?: string } {
  const s = address.trim();
  if (protocol === 'System') return { valid: true };
  if (!s) return { valid: false, error: 'Upstream address is required.' };
  if (s.startsWith('sdns://')) {
    return s.length >= 12
      ? { valid: true }
      : { valid: false, error: 'DNS stamp (sdns://) looks truncated.' };
  }
  if (protocol === 'DoH') {
    return s.startsWith('https://')
      ? { valid: true }
      : { valid: false, error: 'DoH upstream must start with https:// or sdns://.' };
  }
  if (protocol === 'DoT') {
    return s.startsWith('tls://')
      ? { valid: true }
      : { valid: false, error: 'DoT upstream must start with tls:// or sdns://.' };
  }
  if (protocol === 'DoQ') {
    return s.startsWith('quic://')
      ? { valid: true }
      : { valid: false, error: 'DoQ upstream must start with quic:// or sdns://.' };
  }
  if (protocol === 'DNSCrypt') {
    return s.startsWith('sdns://')
      ? { valid: true }
      : { valid: false, error: 'DNSCrypt upstream requires an sdns:// stamp.' };
  }
  // Plain
  if (/^[a-zA-Z0-9.:[\]-]+$/.test(s)) return { valid: true };
  return { valid: false, error: 'Enter a valid IP address or hostname.' };
}

export function isValidFallbackDomain(raw: string): { valid: boolean; error?: string } {
  const s = raw.trim();
  if (!s) return { valid: false, error: 'Domain pattern cannot be empty.' };
  if (s.endsWith('*')) {
    return { valid: false, error: 'Trailing wildcard (*) is not allowed in fallback domains.' };
  }
  if (!/^[a-zA-Z0-9_.*-]+$/.test(s)) {
    return { valid: false, error: 'Only a-z, A-Z, 0-9, _, -, ., and non-trailing * are allowed.' };
  }
  return { valid: true };
}

export interface ParsedWgConf {
  valid: boolean;
  errors: string[];
  hasPrivateKey: boolean;
  address: string;
  dns: string;
  mtu: number;
  peerPublicKey: string;
  endpoint: string;
  allowedIps: string;
  persistentKeepalive: number;
}

export function parseWireGuardConf(raw: string): ParsedWgConf {
  const errors: string[] = [];
  let section: 'none' | 'interface' | 'peer' = 'none';
  let hasPrivateKey = false;
  let address = '';
  let dns = '';
  let mtu = 1420;
  let peerPublicKey = '';
  let endpoint = '';
  let allowedIps = '0.0.0.0/0, ::/0';
  let persistentKeepalive = 25;

  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      const name = line.slice(1, -1).trim().toLowerCase();
      if (name === 'interface' || name === 'peer') section = name;
      else {
        section = 'none';
        errors.push(`Line ${i + 1}: unknown section [${name}]`);
      }
      continue;
    }
    const eq = line.indexOf('=');
    if (eq === -1) {
      errors.push(`Line ${i + 1}: expected key = value`);
      continue;
    }
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim();
    if (section === 'interface') {
      if (key === 'privatekey') hasPrivateKey = val.length >= 16 && !val.includes('<insert');
      else if (key === 'address') address = val;
      else if (key === 'dns') dns = val;
      else if (key === 'mtu') {
        const n = parseInt(val, 10);
        if (Number.isNaN(n) || n < 576 || n > 9000) errors.push(`Line ${i + 1}: MTU must be 576–9000`);
        else mtu = n;
      }
    } else if (section === 'peer') {
      if (key === 'publickey') peerPublicKey = val;
      else if (key === 'endpoint') endpoint = val;
      else if (key === 'allowedips') allowedIps = val;
      else if (key === 'persistentkeepalive') {
        const n = parseInt(val, 10);
        if (!Number.isNaN(n) && n >= 0) persistentKeepalive = n;
      }
    }
  }

  if (!hasPrivateKey) errors.push('Missing valid [Interface] PrivateKey (placeholder rejected)');
  if (!address) errors.push('Missing [Interface] Address');
  if (!peerPublicKey) errors.push('Missing [Peer] PublicKey');
  if (!endpoint) errors.push('Missing [Peer] Endpoint');

  return {
    valid: errors.length === 0,
    errors,
    hasPrivateKey,
    address,
    dns,
    mtu,
    peerPublicKey,
    endpoint,
    allowedIps,
    persistentKeepalive,
  };
}

export async function createSaltedHash(secret: string): Promise<string> {
  const saltBytes = new Uint8Array(12);
  crypto.getRandomValues(saltBytes);
  const saltHex = Array.from(saltBytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  const payload = new TextEncoder().encode(`${saltHex}:${secret}`);
  const digest = await crypto.subtle.digest('SHA-256', payload);
  const hashHex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `sw-sha256$${saltHex}$${hashHex}`;
}

export async function verifySaltedHash(secret: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'sw-sha256') return false;
  const [, saltHex, expectedHex] = parts;
  const payload = new TextEncoder().encode(`${saltHex}:${secret}`);
  const digest = await crypto.subtle.digest('SHA-256', payload);
  const actualHex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return actualHex === expectedHex;
}

export function formatBytesCompact(bytes: number): string {
  if (bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
