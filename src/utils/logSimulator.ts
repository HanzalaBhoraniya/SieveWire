import {
  ContentTypeUI,
  FilteringLogActionCode,
  FilteringLogRecord,
  GeneratedRuleTemplates,
  LogRecordBlockType,
  LogRecordType,
  RuleGenerationOptions,
} from '../contracts/types';
import { formatBytesCompact } from './validators';

export const MAX_RECORDS_COUNT = 10_000;
export const AUTOCOMPLETE_RECORDS_COUNT = 1_000;
export const MAX_PREVIEW_CONTENT_SIZE = 3_145_728; // 3 MiB
export const MAX_LINE_LENGTH = 1_024;
export const LINE_BREAK_POSTFIX = '\u2064/* LINE BREAK ADDED BY SIEVEWIRE */';

export const LOG_RECORD_TYPE_LABELS: Record<LogRecordType, string> = {
  [LogRecordType.Blocked]: 'Blocked',
  [LogRecordType.Whitelisted]: 'Whitelisted',
  [LogRecordType.Processed]: 'Processed',
  [LogRecordType.ProcessedMeta]: 'ProcessedMeta',
  [LogRecordType.Failed]: 'Failed',
  [LogRecordType.Bypassed]: 'Bypassed',
};

export const LOG_BLOCK_TYPE_LABELS: Record<LogRecordBlockType, string> = {
  [LogRecordBlockType.UrlFilter]: 'UrlFilter',
  [LogRecordBlockType.ParentalControl]: 'ParentalControl',
  [LogRecordBlockType.Safebrowsing]: 'Safebrowsing',
  [LogRecordBlockType.StealthMode]: 'StealthMode',
  [LogRecordBlockType.Cosmetic]: 'Cosmetic',
  [LogRecordBlockType.Replace]: 'Replace',
  [LogRecordBlockType.HtmlElement]: 'HtmlElement',
  [LogRecordBlockType.Csp]: 'Csp',
  [LogRecordBlockType.Cookie]: 'Cookie',
  [LogRecordBlockType.Header]: 'Header',
  [LogRecordBlockType.Permissions]: 'Permissions',
  [LogRecordBlockType.JsonPrune]: 'JsonPrune',
  [LogRecordBlockType.XmlPrune]: 'XmlPrune',
  [LogRecordBlockType.Hls]: 'Hls',
  [LogRecordBlockType.RemoveParam]: 'RemoveParam',
  [LogRecordBlockType.ReferrerPolicy]: 'ReferrerPolicy',
  [LogRecordBlockType.Extension]: 'Extension',
  [LogRecordBlockType.UrlTransform]: 'UrlTransform',
};

export function contentTypeLabel(type: ContentTypeUI): string {
  switch (type) {
    case ContentTypeUI.HTML:
      return 'HTML';
    case ContentTypeUI.CSS:
      return 'CSS';
    case ContentTypeUI.Javascript:
      return 'JS';
    case ContentTypeUI.Ajax:
      return 'AJAX';
    case ContentTypeUI.Image:
      return 'Image';
    case ContentTypeUI.Media:
      return 'Media';
    case ContentTypeUI.Connection:
      return 'Connection';
    case ContentTypeUI.HttpsTunnel:
      return 'HTTPS Tunnel';
    case ContentTypeUI.Cookie:
      return 'Cookie';
    case ContentTypeUI.DNS:
      return 'DNS';
    case ContentTypeUI.Other:
    default:
      return 'Other';
  }
}

function makeHeadersString(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
}

function formatTime(ts: number): string {
  const d = new Date(ts);
  return `${d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}.${String(
    d.getMilliseconds()
  ).padStart(3, '0')}`;
}

interface Scenario {
  host: string;
  path: string;
  method: string;
  protocol: string;
  app: string;
  appPath: string;
  pid: number;
  contentType: ContentTypeUI;
  logRecordType: LogRecordType;
  blockType: LogRecordBlockType;
  statusCode: number;
  statusDesc: string;
  isThirdParty: boolean;
  isDnsBased?: boolean;
  rule?: string;
  source?: string;
  filterId?: number;
  dnsType?: string;
  dnsAnswer?: string;
  dnsUpstream?: string;
  reqSize: number;
  resSize: number;
  originalCookie?: string;
  modifiedCookie?: string;
  elementOverview?: string;
  elementContent?: string;
  ech?: boolean;
  tlsVersion?: string;
  cipher?: string;
  certIssuer?: string;
  stealthOptions?: number;
  stealthText?: string;
  previewType?: 'none' | 'image' | 'text';
  previewBody?: string;
  imageDims?: { width: number; height: number };
  firedLists?: Partial<
    Pick<
      FilteringLogRecord,
      | 'firedBadFilterRules'
      | 'firedBasicContentRules'
      | 'firedContentRules'
      | 'firedCookieRules'
      | 'firedCspRules'
      | 'firedExtensionRules'
      | 'firedHlsRules'
      | 'firedJsonPruneRules'
      | 'firedPermissionsRules'
      | 'firedReferrerPolicyRules'
      | 'firedRemoveHeaderRules'
      | 'firedRemoveParamRules'
      | 'firedReplaceRules'
      | 'firedStealthRules'
      | 'firedUrlTransformRules'
      | 'firedXmlPruneRules'
    >
  >;
}

const MINIFIED_JS_SAMPLE = `/* minified bundle preview */ (function(w,d){${Array.from(
  { length: 42 },
  (_, i) => `var _k${i}="telemetry_probe_${i}_payload_segment_${i * 17}";if(w.__sw){w.__sw(${i},_k${i});}`
).join('')}})(window,document);`;

const SCENARIOS: Scenario[] = [
  {
    host: 'securepubads.g.doubleclick.net',
    path: '/tag/js/gpt.js',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'chrome.exe',
    appPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    pid: 8420,
    contentType: ContentTypeUI.Javascript,
    logRecordType: LogRecordType.Blocked,
    blockType: LogRecordBlockType.UrlFilter,
    statusCode: 0,
    statusDesc: 'Blocked by filter',
    isThirdParty: true,
    rule: '||doubleclick.net^$third-party',
    source: 'EasyList',
    filterId: 2,
    reqSize: 412,
    resSize: 0,
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_AES_128_GCM_SHA256',
    certIssuer: 'Google Trust Services WE1',
    ech: true,
    previewType: 'text',
    previewBody: MINIFIED_JS_SAMPLE,
  },
  {
    host: 'events.data.microsoft.com',
    path: '',
    method: 'QUERY',
    protocol: 'DNS',
    app: 'svchost.exe',
    appPath: 'C:\\Windows\\System32\\svchost.exe',
    pid: 1204,
    contentType: ContentTypeUI.DNS,
    logRecordType: LogRecordType.Blocked,
    blockType: LogRecordBlockType.UrlFilter,
    statusCode: 0,
    statusDesc: 'NXDOMAIN',
    isThirdParty: true,
    isDnsBased: true,
    dnsType: 'A',
    dnsAnswer: 'NXDOMAIN',
    dnsUpstream: 'https://cloudflare-dns.com/dns-query',
    rule: '||events.data.microsoft.com^',
    source: 'OISD Big',
    filterId: 1001,
    reqSize: 64,
    resSize: 82,
  },
  {
    host: 'cdn.example-news.org',
    path: '/assets/app.bundle.js',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'firefox.exe',
    appPath: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe',
    pid: 6212,
    contentType: ContentTypeUI.Javascript,
    logRecordType: LogRecordType.Processed,
    blockType: LogRecordBlockType.Replace,
    statusCode: 200,
    statusDesc: 'OK (body modified)',
    isThirdParty: false,
    rule: '||cdn.example-news.org/assets/app.bundle.js$replace=/adSlot/swNoop/g',
    source: 'Community Base Filter (public mirror)',
    filterId: 1,
    reqSize: 380,
    resSize: 48_920,
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_CHACHA20_POLY1305_SHA256',
    certIssuer: 'Let\'s Encrypt E6',
    ech: false,
    previewType: 'text',
    previewBody: MINIFIED_JS_SAMPLE,
    firedLists: {
      firedReplaceRules: ['||cdn.example-news.org/assets/app.bundle.js$replace=/adSlot/swNoop/g'],
      firedBasicContentRules: ['example-news.org#%#//scriptlet("abort-on-property-read", "adEngine")'],
    },
  },
  {
    host: 'api.example-stream.tv',
    path: '/v2/feed?utm_source=promo&fbclid=IwAR3901',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'msedge.exe',
    appPath: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    pid: 9380,
    contentType: ContentTypeUI.Ajax,
    logRecordType: LogRecordType.Processed,
    blockType: LogRecordBlockType.JsonPrune,
    statusCode: 200,
    statusDesc: 'OK (JSON pruned)',
    isThirdParty: false,
    rule: 'example-stream.tv#$#json-prune $.adPlacements $.playerAds',
    source: 'Community Base Filter (public mirror)',
    filterId: 1,
    reqSize: 510,
    resSize: 18_420,
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_AES_256_GCM_SHA384',
    certIssuer: 'DigiCert TLS RSA SHA256',
    ech: true,
    previewType: 'text',
    previewBody: JSON.stringify(
      { items: [{ id: 'v-101', title: 'Open Source Privacy Tools' }], prunedKeys: ['adPlacements', 'playerAds'] },
      null,
      2
    ),
    firedLists: {
      firedJsonPruneRules: ['example-stream.tv#$#json-prune $.adPlacements $.playerAds'],
      firedRemoveParamRules: ['||api.example-stream.tv^$removeparam=fbclid'],
    },
  },
  {
    host: 'news.ycombinator.com',
    path: '/news',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'firefox.exe',
    appPath: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe',
    pid: 6212,
    contentType: ContentTypeUI.HTML,
    logRecordType: LogRecordType.Processed,
    blockType: LogRecordBlockType.HtmlElement,
    statusCode: 200,
    statusDesc: 'OK (HTML filtered)',
    isThirdParty: false,
    rule: 'news.ycombinator.com$$div[class="promo-banner"]',
    source: 'Community Base Filter (public mirror)',
    filterId: 1,
    reqSize: 420,
    resSize: 31_140,
    elementOverview: '<div class="promo-banner" data-ad="true">Sponsored message removed</div>',
    elementContent:
      '<div class="promo-banner" data-ad="true" style="padding:12px">\n  <a href="https://tracker.invalid/click?id=92">Sponsored message removed by SieveWire HTML filter</a>\n</div>',
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_AES_128_GCM_SHA256',
    certIssuer: 'ISRG Root X1',
    previewType: 'text',
    previewBody: '<!doctype html><html><head><title>News</title></head><body><!-- SieveWire cleaned promo-banner --></body></html>',
    firedLists: {
      firedContentRules: ['news.ycombinator.com$$div[class="promo-banner"]'],
      firedCspRules: ['||news.ycombinator.com^$csp=frame-ancestors \'self\''],
    },
  },
  {
    host: 'analytics.vendor-metrics.net',
    path: '/pixel.gif?cid=7821',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'chrome.exe',
    appPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    pid: 8420,
    contentType: ContentTypeUI.Image,
    logRecordType: LogRecordType.ProcessedMeta,
    blockType: LogRecordBlockType.Cookie,
    statusCode: 200,
    statusDesc: 'OK (cookie modified)',
    isThirdParty: true,
    originalCookie: '_ga=GA1.2.12948291.1700000; _fbp=fb.1.170000.9923; session_ok=1',
    modifiedCookie: 'session_ok=1; Max-Age=10800; SameSite=Lax',
    rule: '$cookie=/^(_ga|_fbp)/;maxAge=10800',
    source: 'EasyPrivacy',
    filterId: 3,
    reqSize: 620,
    resSize: 43,
    previewType: 'image',
    imageDims: { width: 1, height: 1 },
    tlsVersion: 'TLS 1.2',
    cipher: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    certIssuer: 'Cloudflare Inc ECC CA-3',
    firedLists: {
      firedCookieRules: ['$cookie=/^(_ga|_fbp)/;maxAge=10800'],
      firedStealthRules: ['Send DNT: 1', 'Send Sec-GPC: 1', 'Strip X-Client-Data'],
    },
    stealthOptions: 7,
    stealthText: 'Send DNT, Strip X-Client-Data, 3rd-party Cookie TTL',
  },
  {
    host: 'phishing-login-check.invalid',
    path: '/auth/verify',
    method: 'GET',
    protocol: 'HTTPS',
    app: 'chrome.exe',
    appPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    pid: 8420,
    contentType: ContentTypeUI.HTML,
    logRecordType: LogRecordType.Blocked,
    blockType: LogRecordBlockType.Safebrowsing,
    statusCode: 0,
    statusDesc: 'Blocked (SafeBrowsing)',
    isThirdParty: false,
    rule: 'safebrowsing:phishing_hash_prefix',
    source: 'Browsing Security',
    filterId: 90,
    reqSize: 310,
    resSize: 0,
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_AES_128_GCM_SHA256',
    certIssuer: 'Unknown Issuer',
  },
  {
    host: 'docs.github.com',
    path: '/en/repositories',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'chrome.exe',
    appPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    pid: 8420,
    contentType: ContentTypeUI.HTML,
    logRecordType: LogRecordType.Whitelisted,
    blockType: LogRecordBlockType.UrlFilter,
    statusCode: 200,
    statusDesc: 'OK (allowlisted)',
    isThirdParty: false,
    rule: '@@||docs.github.com^$document',
    source: 'User Rules',
    filterId: -2147483648,
    reqSize: 480,
    resSize: 64_200,
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_AES_128_GCM_SHA256',
    certIssuer: 'Sectigo ECC Domain Validation',
    ech: true,
    previewType: 'text',
    previewBody: '<!doctype html><html><body><h1>GitHub Docs</h1><p>Allowlisted by user rule.</p></body></html>',
  },
  {
    host: 'api.example-media.org',
    path: '/large-dump.json',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'Spotify.exe',
    appPath: 'C:\\Users\\dev\\AppData\\Roaming\\Spotify\\Spotify.exe',
    pid: 4512,
    contentType: ContentTypeUI.Ajax,
    logRecordType: LogRecordType.ProcessedMeta,
    blockType: LogRecordBlockType.Header,
    statusCode: 200,
    statusDesc: 'OK (X-Client-Data stripped)',
    isThirdParty: true,
    rule: 'removeheader=x-client-data',
    source: 'Stealth Mode',
    filterId: 4,
    reqSize: 340,
    resSize: 3_620_000, // Triggers >3 MiB preview cap guard
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_AES_128_GCM_SHA256',
    certIssuer: 'Google Trust Services WR2',
    previewType: 'text',
    previewBody: 'A'.repeat(1200),
    firedLists: {
      firedRemoveHeaderRules: ['||api.example-media.org^$removeheader=x-client-data'],
      firedReferrerPolicyRules: ['||api.example-media.org^$referrerpolicy=no-referrer'],
    },
  },
  {
    host: 'ipv6.dns.quad9.net',
    path: '',
    method: 'QUERY',
    protocol: 'DNS',
    app: 'Code.exe',
    appPath: 'C:\\Users\\dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
    pid: 7744,
    contentType: ContentTypeUI.DNS,
    logRecordType: LogRecordType.Bypassed,
    blockType: LogRecordBlockType.UrlFilter,
    statusCode: 0,
    statusDesc: 'NOERROR',
    isThirdParty: false,
    isDnsBased: true,
    dnsType: 'AAAA',
    dnsAnswer: '2620:fe::fe',
    dnsUpstream: 'tls://dns.quad9.net:853',
    reqSize: 58,
    resSize: 96,
  },
  {
    host: 'timeout.slow-cdn.invalid',
    path: '/v1/beacon',
    method: 'POST',
    protocol: 'HTTP/1.1',
    app: 'Discord.exe',
    appPath: 'C:\\Users\\dev\\AppData\\Local\\Discord\\Discord.exe',
    pid: 5102,
    contentType: ContentTypeUI.Connection,
    logRecordType: LogRecordType.Failed,
    blockType: LogRecordBlockType.UrlFilter,
    statusCode: 504,
    statusDesc: 'Upstream timeout',
    isThirdParty: true,
    reqSize: 220,
    resSize: 0,
  },
  {
    host: 'widget.social-embed.net',
    path: '/share.css',
    method: 'GET',
    protocol: 'HTTP/2',
    app: 'chrome.exe',
    appPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    pid: 8420,
    contentType: ContentTypeUI.CSS,
    logRecordType: LogRecordType.Processed,
    blockType: LogRecordBlockType.Cosmetic,
    statusCode: 200,
    statusDesc: 'OK (cosmetic rule)',
    isThirdParty: true,
    rule: '##.social-share-drawer',
    source: "Fanboy's Annoyance List",
    filterId: 14,
    reqSize: 290,
    resSize: 4_810,
    tlsVersion: 'TLS 1.3',
    cipher: 'TLS_AES_128_GCM_SHA256',
    certIssuer: 'DigiCert Global G2',
    firedLists: {
      firedBasicContentRules: ['##.social-share-drawer'],
      firedStealthRules: ['Strip Referer'],
    },
  },
];

let seqId = 2000;

export function createMockLogRecord(indexOffset = 0, timestamp?: number): FilteringLogRecord {
  const s = SCENARIOS[indexOffset % SCENARIOS.length];
  const now = timestamp ?? Date.now() - indexOffset * 250;
  const id = ++seqId;
  const url = s.isDnsBased ? `dns://${s.host}` : `https://${s.host}${s.path}`;
  const reqHeaders: Record<string, string> = s.isDnsBased
    ? { Query: `${s.host} ${s.dnsType ?? 'A'}`, Upstream: s.dnsUpstream ?? 'system' }
    : {
        Host: s.host,
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        Accept: '*/*',
        DNT: '1',
        'Sec-GPC': '1',
        ...(s.originalCookie ? { Cookie: s.originalCookie } : {}),
      };
  const resHeaders: Record<string, string> = s.isDnsBased
    ? { Answer: s.dnsAnswer ?? 'NOERROR', TTL: '300' }
    : {
        'Content-Type':
          s.contentType === ContentTypeUI.HTML
            ? 'text/html; charset=utf-8'
            : s.contentType === ContentTypeUI.Javascript
            ? 'application/javascript'
            : s.contentType === ContentTypeUI.CSS
            ? 'text/css'
            : s.contentType === ContentTypeUI.Image
            ? 'image/gif'
            : 'application/json',
        'Content-Length': String(s.resSize),
        ...(s.modifiedCookie ? { 'Set-Cookie': s.modifiedCookie } : {}),
        'X-SieveWire-Filtered': s.logRecordType === LogRecordType.Bypassed ? 'bypass' : 'true',
      };

  const elapsedMs = Math.floor((id * 7) % 19) + 1;
  const isUserRule = s.filterId === -2147483648 || s.source === 'User Rules';
  const f = s.firedLists ?? {};

  return {
    requestArgId: `arg-${id}-${Math.abs(indexOffset).toString(16)}`,
    connectionId: 400 + (id % 120),
    requestId: id,
    processId: s.pid,
    time: now,
    startProcessRequestTime: now - elapsedMs,
    startProcessRequestTimeString: formatTime(now),
    elapsedMs,
    processRequestElapsedString: `${elapsedMs} ms`,

    appExecutable: s.app,
    appPath: s.appPath,
    process: `${s.app} (${s.pid})`,
    isProxyClientPath: false,

    url,
    name: s.isDnsBased ? s.host : s.path || '/',
    host: s.host,
    source: s.source,
    redirectUrl: s.logRecordType === LogRecordType.ProcessedMeta ? undefined : undefined,
    method: s.method,
    protocolType: s.protocol,
    remoteIpAddress: s.isDnsBased ? '1.1.1.1' : `104.18.${(id % 200) + 1}.${(id % 240) + 10}`,
    statusCode: s.statusCode,
    statusDescription: s.statusDesc,
    statusString: s.statusCode > 0 ? `${s.statusCode} ${s.statusDesc}` : s.statusDesc,
    requestSizeBytes: s.reqSize,
    responseSizeBytes: s.resSize,
    size: s.resSize > 0 ? formatBytesCompact(s.resSize) : '—',
    requestHeaders: reqHeaders,
    requestHeadersString: makeHeadersString(reqHeaders),
    responseHeaders: resHeaders,
    responseHeadersString: makeHeadersString(resHeaders),

    contentType: s.contentType,
    typeName: contentTypeLabel(s.contentType),
    contentTypeString: contentTypeLabel(s.contentType),
    elementContentOverview: s.elementOverview,
    elementContent: s.elementContent,

    previewType: s.previewType ?? 'none',
    previewBody: s.previewBody,
    previewImageDimensions: s.imageDims,

    hasTlsInfo: Boolean(s.tlsVersion),
    tlsVersion: s.tlsVersion,
    cipher: s.cipher,
    certificateIssuer: s.certIssuer,
    encryptedClientHelloEnabled: Boolean(s.ech),
    echStateText: s.ech ? 'ECH Active (encrypted SNI)' : 'Standard ClientHello',
    tooltipCertificateCipherFirst: s.cipher,
    tooltipCertificateCipherSecond: s.tlsVersion,
    tooltipCertificateClientHello: s.ech ? 'Encrypted' : 'Plaintext',
    tooltipCertificateIssuerFirst: s.certIssuer,
    tooltipCertificateIssuerSecond: 'Verified locally',
    tooltipCertificateProtocolVersion: s.tlsVersion,

    dnsAnswer: s.dnsAnswer,
    dnsStatus: s.isDnsBased ? s.statusDesc : undefined,
    dnsType: s.dnsType,
    dnsUpstream: s.dnsUpstream,

    originalCookie: s.originalCookie,
    modifiedCookie: s.modifiedCookie,
    appliedStealthModeOptions: s.stealthOptions ?? 0,
    appliedStealthModeOptionsString: s.stealthText,

    logRecordType: s.logRecordType,
    postAppliedLogRecordType: null,
    usePostAppliedLogRecordType: false,
    blockType: s.blockType,
    recordTypeDescription: LOG_RECORD_TYPE_LABELS[s.logRecordType],
    summary: `${LOG_RECORD_TYPE_LABELS[s.logRecordType]} · ${LOG_BLOCK_TYPE_LABELS[s.blockType]}`,
    isRecordShown: true,
    isBlockedOrHtmlRemoved:
      s.logRecordType === LogRecordType.Blocked || s.blockType === LogRecordBlockType.HtmlElement,
    isConnectionBased: s.contentType === ContentTypeUI.Connection,
    isContentFilterRuleBased:
      s.blockType === LogRecordBlockType.Cosmetic || s.blockType === LogRecordBlockType.HtmlElement,
    isCookieBased: s.blockType === LogRecordBlockType.Cookie,
    isCspBased: s.blockType === LogRecordBlockType.Csp,
    isDnsBased: Boolean(s.isDnsBased),
    isFromCache: false,
    isHttpsFilteringEnabled: !s.isDnsBased,
    isOutboundProxyUsed: false,
    isReplaceBased: s.blockType === LogRecordBlockType.Replace,
    isThirdParty: s.isThirdParty,

    rule: s.rule,
    rules: s.rule,
    ruleUI: s.rule,
    ruleItems: s.rule ? [s.rule] : [],
    isRulesAvailable: Boolean(s.rule),
    isFiltersAvailable: Boolean(s.source),
    firedFilterId: s.filterId,
    firedFilter: s.source,
    filterOnly: s.source,
    language: 'en',
    isUserRule,

    firedBadFilterRules: f.firedBadFilterRules ?? [],
    firedBasicContentRules: f.firedBasicContentRules ?? [],
    firedContentRules: f.firedContentRules ?? [],
    firedCookieRules: f.firedCookieRules ?? [],
    firedCspRules: f.firedCspRules ?? [],
    firedExtensionRules: f.firedExtensionRules ?? [],
    firedHlsRules: f.firedHlsRules ?? [],
    firedJsonPruneRules: f.firedJsonPruneRules ?? [],
    firedPermissionsRules: f.firedPermissionsRules ?? [],
    firedReferrerPolicyRules: f.firedReferrerPolicyRules ?? [],
    firedRemoveHeaderRules: f.firedRemoveHeaderRules ?? [],
    firedRemoveParamRules: f.firedRemoveParamRules ?? [],
    firedReplaceRules: f.firedReplaceRules ?? [],
    firedStealthRules: f.firedStealthRules ?? [],
    firedUrlTransformRules: f.firedUrlTransformRules ?? [],
    firedXmlPruneRules: f.firedXmlPruneRules ?? [],
  };
}

export function generateSeedLogs(count = 40): FilteringLogRecord[] {
  const now = Date.now();
  return Array.from({ length: count }, (_, i) => createMockLogRecord(i, now - i * 4200));
}

export function buildRuleTemplates(
  record: FilteringLogRecord,
  action: FilteringLogActionCode
): GeneratedRuleTemplates {
  const prefix = action === FilteringLogActionCode.Unblock ? '@@' : '';
  const rootDomain = record.host.split('.').slice(-2).join('.');
  const isDns = record.isDnsBased;

  if (isDns) {
    return {
      code: action,
      allowedOptions:
        RuleGenerationOptions.AllDomains |
        RuleGenerationOptions.Important |
        RuleGenerationOptions.DnsType,
      requiredOptions: RuleGenerationOptions.None,
      suggestedOptions: RuleGenerationOptions.Important,
      templates: [
        { templateId: 'dns-exact', template: `${prefix}||${record.host}^` },
        { templateId: 'dns-root', template: `${prefix}||${rootDomain}^` },
        {
          templateId: 'dns-rewrite',
          template:
            action === FilteringLogActionCode.Block
              ? `||${record.host}^$dnsrewrite=NXDOMAIN`
              : `@@||${record.host}^`,
        },
      ],
    };
  }

  return {
    code: action,
    allowedOptions:
      RuleGenerationOptions.AllDomains |
      RuleGenerationOptions.Important |
      RuleGenerationOptions.Thirdparty |
      RuleGenerationOptions.Appname |
      RuleGenerationOptions.Removeparam,
    requiredOptions: RuleGenerationOptions.None,
    suggestedOptions: record.isThirdParty
      ? RuleGenerationOptions.Thirdparty | RuleGenerationOptions.Important
      : RuleGenerationOptions.None,
    templates: [
      { templateId: 'http-domain', template: `${prefix}||${record.host}^` },
      { templateId: 'http-root', template: `${prefix}||${rootDomain}^` },
      { templateId: 'http-path', template: `${prefix}||${record.host}${record.name.split('?')[0]}` },
    ],
  };
}

export function applyRuleOptions(
  templateStr: string,
  options: number,
  record: FilteringLogRecord
): string {
  const base = templateStr.split('$')[0].trim();
  const existingMods = templateStr.includes('$')
    ? templateStr
        .split('$')[1]
        .split(',')
        .map((m) => m.trim())
        .filter(Boolean)
    : [];
  const mods = new Set<string>(existingMods);

  if (options & RuleGenerationOptions.AllDomains) {
    if (!base.includes('*')) {
      // Keep base clean, signal wildcard scope
    }
  }
  if (options & RuleGenerationOptions.Important) mods.add('important');
  if (!record.isDnsBased && options & RuleGenerationOptions.Thirdparty) mods.add('third-party');
  if (!record.isDnsBased && options & RuleGenerationOptions.Appname) {
    mods.add(`app=${record.appExecutable}`);
  }
  if (!record.isDnsBased && options & RuleGenerationOptions.Removeparam) {
    mods.add('removeparam');
  }
  if (record.isDnsBased && options & RuleGenerationOptions.DnsType) {
    mods.add(`dnstype=${record.dnsType ?? 'A'}`);
  }

  let out = base;
  if (options & RuleGenerationOptions.AllDomains) {
    out = out.replace(/^(@?@?\|\|)([^/^]+)/, '$1*$2*');
  }
  return mods.size > 0 ? `${out}$${Array.from(mods).join(',')}` : out;
}

export function formatPreviewWithSoftWrap(raw: string): { text: string; wrappedLines: number } {
  const lines = raw.split(/\r?\n/);
  const out: string[] = [];
  let wrappedLines = 0;
  for (let line of lines) {
    if (line.length > MAX_LINE_LENGTH) {
      wrappedLines++;
      while (line.length > MAX_LINE_LENGTH) {
        out.push(line.slice(0, MAX_LINE_LENGTH) + LINE_BREAK_POSTFIX);
        line = line.slice(MAX_LINE_LENGTH);
      }
      out.push(line);
    } else {
      out.push(line);
    }
  }
  return { text: out.join('\n'), wrappedLines };
}
