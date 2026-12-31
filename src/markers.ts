import {
  decodeBase64Utf8,
  encodeBase64UrlUtf8,
  encodeBase64Utf8,
  isRecord,
  sanitizeSurrogates
} from './encoding.js';

function randomDigits(length: number): string {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('Web Crypto getRandomValues is required to generate Clash markers');
  }
  let digits = '';
  const limit = 256 - (256 % 10);
  while (digits.length < length) {
    const bytes = new Uint8Array(length * 2);
    cryptoObj.getRandomValues(bytes);
    for (const byte of bytes) {
      if (byte >= limit) continue;
      digits += String(byte % 10);
      if (digits.length === length) break;
    }
  }
  return digits;
}

/**
 * Generates a digit-only Clash temporary marker prefix like `_482910384719203_`.
 * Contains no ASCII letters so it never triggers ACL4SSR country/region/rate regexes
 * (such as `KR`, `PK`, `CN`, `DE`, `CA`, `NF`, `2x`).
 */
export function createClashMarkerPrefix(): string {
  return `_${randomDigits(15)}_`;
}

export function formatClashMarker(prefix: string, oneBasedIndex: number): string {
  return `${prefix}${oneBasedIndex}_`;
}

export function createClashMarkerPattern(prefix: string): RegExp {
  const escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`${escaped}([1-9][0-9]*)_`, 'g');
}

export function createClashMarkerPresencePattern(prefix: string): RegExp {
  const escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(escaped);
}

export function formatMarkedNodeName(baseName: string, prefix: string, oneBasedIndex: number): string {
  return `${sanitizeSurrogates(baseName)} ${formatClashMarker(prefix, oneBasedIndex)}`;
}

/**
 * Injects a temporary marker into a share link copy without mutating the original source.
 */
export function injectClashMarkerIntoLink(link: string, type: string, labeledName: string): string {
  const core = link.split('#', 1)[0] ?? '';
  if (type === 'vmess') {
    const parsed: unknown = JSON.parse(decodeBase64Utf8(core.slice('vmess://'.length)));
    if (!isRecord(parsed)) {
      throw new Error('Invalid VMess payload');
    }
    return markVmess(parsed, labeledName);
  }

  if (type === 'ssr') {
    const decoded = decodeBase64Utf8(core.slice('ssr://'.length));
    const separator = decoded.indexOf('/?');
    const connection = separator < 0 ? decoded : decoded.slice(0, separator);
    const query = separator < 0 ? '' : decoded.slice(separator + 2);
    const params = new URLSearchParams(query);
    return markSsr(connection, params, labeledName);
  }

  return `${core}#${encodeURIComponent(sanitizeSurrogates(labeledName))}`;
}

export function markVmess(parsed: Record<string, unknown>, label: string): string {
  return 'vmess://' + encodeBase64Utf8(JSON.stringify({ ...parsed, ps: label }));
}

export function markSsr(connection: string, params: URLSearchParams, label: string): string {
  params.set('remarks', encodeBase64UrlUtf8(label));
  return 'ssr://' + encodeBase64UrlUtf8(`${connection}/?${params.toString()}`);
}
