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
    return s.length >= 12 && !/\s/.test(s)
      ? { valid: true }
      : { valid: false, error: 'DNS stamp (sdns://) looks truncated or contains whitespace.' };
  }
  const validateUrlUpstream = (
    expectedProtocol: 'https:' | 'tls:' | 'quic:',
    label: string
  ): { valid: boolean; error?: string } => {
    if (/\s/.test(s)) {
      return { valid: false, error: `${label} upstream must not contain whitespace.` };
    }
    if (!s.startsWith(`${expectedProtocol}//`)) {
      return {
        valid: false,
        error: `${label} upstream must start with ${expectedProtocol}// or sdns://.`,
      };
    }
    try {
      const u = new URL(s);
      if (u.protocol !== expectedProtocol || !u.hostname) {
        return { valid: false, error: `${label} upstream must include a valid hostname.` };
      }
      return { valid: true };
    } catch {
      return { valid: false, error: `${label} upstream URL is invalid.` };
    }
  };
  if (protocol === 'DoH') {
    return validateUrlUpstream('https:', 'DoH');
  }
  if (protocol === 'DoT') {
    return validateUrlUpstream('tls:', 'DoT');
  }
  if (protocol === 'DoQ') {
    return validateUrlUpstream('quic:', 'DoQ');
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
  if (s.startsWith('.') || s.endsWith('.') || s.includes('..') || !/[a-zA-Z0-9]/.test(s)) {
    return { valid: false, error: 'Enter a valid domain pattern without leading, trailing, or consecutive dots.' };
  }
  return { valid: true };
}

export interface ParsedWgPeer {
  publicKey: string;
  endpoint: string;
  allowedIps: string;
  presharedKey?: string;
  persistentKeepalive: number;
}

export interface ParsedWgConf {
  valid: boolean;
  errors: string[];
  hasPrivateKey: boolean;
  address: string;
  dns: string;
  mtu: number;
  peers: ParsedWgPeer[];
  peerCount: number;
  peerPublicKey: string;
  endpoint: string;
  allowedIps: string;
  persistentKeepalive: number;
}

function isValidWireGuardKeyBase64(val: string): boolean {
  const s = val.trim();
  if (!s || s.includes('<insert')) return false;
  if (!/^[A-Za-z0-9+/]{43}=$/.test(s)) return false;
  try {
    const raw = atob(s);
    return raw.length === 32;
  } catch {
    return false;
  }
}

function isValidWireGuardEndpoint(val: string): boolean {
  const s = val.trim();
  if (!s || /\s/.test(s)) return false;

  const isValidPort = (portStr: string): boolean => {
    if (!/^\d+$/.test(portStr)) return false;
    const port = Number(portStr);
    return Number.isInteger(port) && port >= 1 && port <= 65535;
  };

  if (s.startsWith('[')) {
    const match = /^\[([^\]]+)\]:(\d+)$/.exec(s);
    if (!match) return false;
    const [, host, portStr] = match;
    return isValidIpAddress(host) && host.includes(':') && isValidPort(portStr);
  }

  const match = /^([^:[\]]+):(\d+)$/.exec(s);
  if (!match) return false;
  const [, host, portStr] = match;
  if (!isValidPort(portStr)) return false;
  if (isValidIpAddress(host)) return true;
  return /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(host) && !host.includes('..');
}

export function parseWireGuardConf(raw: string): ParsedWgConf {
  const errors: string[] = [];
  let section: 'none' | 'interface' | 'peer' = 'none';
  let hasPrivateKey = false;
  let address = '';
  let dns = '';
  let mtu = 1420;
  const peers: ParsedWgPeer[] = [];
  let currentPeer: ParsedWgPeer | null = null;

  const finalizePeer = () => {
    if (currentPeer) {
      peers.push(currentPeer);
      currentPeer = null;
    }
  };

  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      finalizePeer();
      const name = line.slice(1, -1).trim().toLowerCase();
      if (name === 'interface') {
        section = 'interface';
      } else if (name === 'peer') {
        section = 'peer';
        currentPeer = {
          publicKey: '',
          endpoint: '',
          allowedIps: '0.0.0.0/0, ::/0',
          persistentKeepalive: 25,
        };
      } else {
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
      if (key === 'privatekey') {
        hasPrivateKey = isValidWireGuardKeyBase64(val);
        if (!hasPrivateKey) {
          errors.push(`Line ${i + 1}: PrivateKey must be a valid 32-byte base64 WireGuard key`);
        }
      } else if (key === 'address') address = val;
      else if (key === 'dns') dns = val;
      else if (key === 'mtu') {
        const n = parseInt(val, 10);
        if (Number.isNaN(n) || n < 576 || n > 9000) errors.push(`Line ${i + 1}: MTU must be 576–9000`);
        else mtu = n;
      }
    } else if (section === 'peer' && currentPeer) {
      if (key === 'publickey') {
        if (!isValidWireGuardKeyBase64(val)) {
          errors.push(`Line ${i + 1}: Peer PublicKey must be a valid 32-byte base64 WireGuard key`);
        }
        currentPeer.publicKey = val;
      } else if (key === 'presharedkey') {
        if (!isValidWireGuardKeyBase64(val)) {
          errors.push(`Line ${i + 1}: Peer PresharedKey must be a valid 32-byte base64 WireGuard key`);
        }
        currentPeer.presharedKey = val;
      } else if (key === 'endpoint') {
        currentPeer.endpoint = val;
        if (val && !isValidWireGuardEndpoint(val)) {
          errors.push(`Line ${i + 1}: Endpoint must be host:port or [ipv6]:port with port 1–65535`);
        }
      } else if (key === 'allowedips') currentPeer.allowedIps = val;
      else if (key === 'persistentkeepalive') {
        if (!/^\d+$/.test(val)) {
          errors.push(`Line ${i + 1}: PersistentKeepalive must be an integer between 0 and 65535`);
        } else {
          const n = Number(val);
          if (!Number.isInteger(n) || n < 0 || n > 65535) {
            errors.push(`Line ${i + 1}: PersistentKeepalive must be an integer between 0 and 65535`);
          } else {
            currentPeer.persistentKeepalive = n;
          }
        }
      }
    }
  }
  finalizePeer();

  if (!hasPrivateKey) errors.push('Missing valid [Interface] PrivateKey (placeholder rejected)');
  if (!address) errors.push('Missing [Interface] Address');
  if (peers.length === 0) {
    errors.push('Missing at least one [Peer] section');
  } else {
    peers.forEach((peer, idx) => {
      if (!peer.publicKey) errors.push(`Peer ${idx + 1}: Missing PublicKey`);
      if (!peer.endpoint) errors.push(`Peer ${idx + 1}: Missing Endpoint`);
    });
  }

  const primary = peers[0];
  return {
    valid: errors.length === 0,
    errors,
    hasPrivateKey,
    address,
    dns,
    mtu,
    peers,
    peerCount: peers.length,
    peerPublicKey: primary?.publicKey ?? '',
    endpoint: primary?.endpoint ?? '',
    allowedIps: primary?.allowedIps ?? '0.0.0.0/0, ::/0',
    persistentKeepalive: primary?.persistentKeepalive ?? 25,
  };
}

const PBKDF2_ITERATIONS = 600_000;

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Browser-preview PBKDF2-SHA256 password hash fallback (600,000 iterations, constant-time verify).
 * In the native desktop build, parental passwords are hashed and verified by the service via Argon2id.
 */
export async function createSaltedHash(secret: string): Promise<string> {
  const saltBytes = new Uint8Array(16);
  crypto.getRandomValues(saltBytes);
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    key,
    256
  );
  return `sw-pbkdf2$${PBKDF2_ITERATIONS}$${bytesToHex(saltBytes)}$${bytesToHex(new Uint8Array(bits))}`;
}

export async function verifySaltedHash(secret: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'sw-pbkdf2') return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 5_000_000) return false;
  const saltBytes = hexToBytes(parts[2]);
  const expectedBytes = hexToBytes(parts[3]);
  if (!saltBytes || !expectedBytes || saltBytes.length < 8 || expectedBytes.length !== 32) return false;

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes as BufferSource, iterations, hash: 'SHA-256' },
    key,
    256
  );
  return constantTimeEqualBytes(new Uint8Array(bits), expectedBytes);
}

export function formatBytesCompact(bytes: number): string {
  if (bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
