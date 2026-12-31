export const NODE_LINE_BREAK = /\r\n?|\n/;
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
export function encodeBase64Utf8(value) {
    const bytes = utf8Encoder.encode(value);
    const chunks = [];
    for (let index = 0; index < bytes.length; index += 8192) {
        chunks.push(String.fromCharCode(...bytes.subarray(index, index + 8192)));
    }
    return btoa(chunks.join(''));
}
export function encodeBase64UrlUtf8(value) {
    return encodeBase64Utf8(value)
        .replaceAll('+', '-')
        .replaceAll('/', '_')
        .replace(/=+$/, '');
}
export function decodeBase64Utf8(value) {
    const normalized = value.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized) || normalized.length % 4 === 1) {
        throw new Error('Base64 内容无效');
    }
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    return utf8Decoder.decode(bytes);
}
export function safeDecodeURIComponent(value) {
    try {
        return decodeURIComponent(value);
    }
    catch {
        return value;
    }
}
export function sanitizeSingleLineText(value, maxCodePoints) {
    return Array.from(value.replace(/[\u0000-\u001f\u007f]/g, ' '))
        .slice(0, maxCodePoints)
        .join('');
}
export function sanitizeSurrogates(value) {
    return value.replace(/[\uD800-\uDFFF]/gu, '\uFFFD');
}
/** Decode the original, case-sensitive payload before URL parsing can alter it. */
export function decodeSudokuShortLink(line) {
    const payload = line.slice('sudoku://'.length).split('#', 1)[0] ?? '';
    if (!payload || payload.includes('@'))
        return undefined;
    try {
        const json = JSON.parse(decodeBase64Utf8(payload));
        if (!isRecord(json))
            return undefined;
        const firstString = (...values) => values.find((value) => typeof value === 'string' && Boolean(value.trim())) ?? '';
        return {
            server: firstString(json.h, json.host, json.server),
            port: json.p || json.port,
            key: firstString(json.k, json.key),
            name: firstString(json.name, json.ps).trim()
        };
    }
    catch {
        return undefined;
    }
}
export function readFragmentName(line) {
    const hash = line.indexOf('#');
    return hash < 0 ? '' : safeDecodeURIComponent(line.slice(hash + 1)).trim();
}
export function parseNodeDisplayName(content, fallbackName = '') {
    const firstLine = content.split(NODE_LINE_BREAK, 1)[0] ?? '';
    if (/^vmess:\/\//i.test(firstLine)) {
        const raw = firstLine.slice('vmess://'.length);
        const hash = raw.indexOf('#');
        const encoded = hash >= 0 ? raw.slice(0, hash) : raw;
        if (encoded) {
            try {
                const parsed = JSON.parse(decodeBase64Utf8(encoded));
                if (isRecord(parsed) && typeof parsed.ps === 'string' && parsed.ps.trim()) {
                    return parsed.ps.trim();
                }
            }
            catch {
                // Fall through to hash fragment or fallback.
            }
        }
    }
    if (/^ssr:\/\//i.test(firstLine)) {
        const raw = firstLine.slice('ssr://'.length).split('#', 1)[0] ?? '';
        if (raw) {
            try {
                const decoded = decodeBase64Utf8(raw);
                const separator = decoded.indexOf('/?');
                if (separator >= 0) {
                    const remarks = new URLSearchParams(decoded.slice(separator + 2)).get('remarks');
                    if (remarks) {
                        const decodedRemarks = decodeBase64Utf8(remarks).trim();
                        if (decodedRemarks)
                            return decodedRemarks;
                    }
                }
            }
            catch {
                // Fall through to hash fragment or fallback.
            }
        }
    }
    const fragment = readFragmentName(firstLine);
    if (fragment)
        return fragment;
    if (/^sudoku:\/\//i.test(firstLine)) {
        return decodeSudokuShortLink(firstLine)?.name || fallbackName;
    }
    return fallbackName;
}
export function isRecord(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}
