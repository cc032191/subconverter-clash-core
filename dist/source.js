import { decodeBase64Utf8, decodeSudokuShortLink, isRecord, parseNodeDisplayName, readFragmentName, safeDecodeURIComponent } from './encoding.js';
import { firstPortInList, isHysteria2Protocol, normalizePortList, prepareHysteria2Copy, readHysteria2Pin } from './hysteria2.js';
import { markSsr, markVmess } from './markers.js';
export const LOCAL_PROXY_TYPES = new Set([
    'direct',
    'reject',
    'reject-drop',
    'block',
    'dns',
    'selector',
    'select',
    'urltest',
    'url-test',
    'fallback',
    'load-balance',
    'compatible',
    'pass'
]);
/**
 * Protocols that subconverter-ng 0.16.0 defaulted to `udp: true`,
 * whereas subconverter-ng 0.18.0 and later omit `udp` when not explicitly declared in the share link.
 */
export const UDP_DEFAULT_PROTOCOLS = new Set([
    'ss',
    'ssr',
    'vmess',
    'vless',
    'trojan',
    'anytls'
]);
const TLS_PROTOCOLS = new Set([
    'trojan',
    'anytls',
    'hysteria',
    'hysteria2',
    'shadowquic',
    'tuic',
    'https'
]);
const VALID_IP_VERSIONS = new Set([
    'dual',
    'ipv4',
    'ipv6',
    'ipv4-prefer',
    'ipv6-prefer'
]);
const PROTOCOL_ALIASES = {
    hy: 'hysteria',
    hy2: 'hysteria2',
    sq: 'shadowquic',
    shadowsocks: 'ss',
    https: 'http',
    socks: 'socks5',
    socks4: 'socks5',
    socks4a: 'socks5',
    socks5h: 'socks5'
};
// VMess and SSR have dedicated payload parsers before the URL path.
const URL_PROXY_TYPES = new Set([
    'ss', 'vless', 'trojan', 'anytls', 'hysteria', 'hysteria2', 'tuic',
    'sudoku', 'shadowquic', 'http', 'socks5', 'ssh', 'snell'
]);
const shareSchemes = ['vmess', 'ssr', ...URL_PROXY_TYPES, ...Object.keys(PROTOCOL_ALIASES)]
    .filter(scheme => normalizeProtocolType(scheme) !== 'http');
// A second link may be glued directly to the first label. Web and WebSocket URLs
// are common in remarks and ECH parameters and may be part of the first link.
export function hasEmbeddedNodeLink(line) {
    for (let end = line.indexOf('://', line.indexOf('://') + 3); end >= 0; end = line.indexOf('://', end + 3)) {
        const before = line.slice(Math.max(0, end - 32), end).toLowerCase();
        if (!shareSchemes.some(scheme => before.endsWith(scheme)))
            continue;
        // A label may mention a scheme ("支持 vless://") without a second connection.
        const next = line.indexOf('://', end + 3);
        const tail = /^[^\s#?]+(?:\?[^\s#]*)?/.exec(line.slice(end + 3, next < 0 ? undefined : next))?.[0];
        if (!tail)
            continue;
        // A label ending in "w" followed by an SS link also spells "wss://".
        if (!before.endsWith('wss') && (/^[^?]*(?:@|:\d)/.test(tail) || /[?&]auth=./i.test(tail)))
            return true;
        // VMess, SSR, legacy SS and Sudoku can hide the entire endpoint in Base64.
        if (shareSchemes.some(scheme => before.endsWith(scheme) && parseSourceConnection(scheme + '://' + tail))) {
            return true;
        }
    }
    return false;
}
export function normalizeProtocolType(type) {
    const lower = type.trim().toLowerCase();
    return Object.hasOwn(PROTOCOL_ALIASES, lower) ? PROTOCOL_ALIASES[lower] : lower;
}
export function normalizeHost(host) {
    const cleaned = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (!cleaned)
        return '';
    if (!cleaned.includes(':')) {
        return cleaned.replace(/\.$/, '');
    }
    try {
        return new URL(`http://[${cleaned}]`).hostname.replace(/^\[|\]$/g, '');
    }
    catch {
        return cleaned;
    }
}
export function isValidPort(port) {
    if (!/^\d{1,5}$/.test(port))
        return false;
    const numeric = Number(port);
    return Number.isInteger(numeric) && numeric >= 1 && numeric <= 65535;
}
export function parseBooleanSetting(value, allowYesNoOnOff = false) {
    if (typeof value === 'boolean')
        return value;
    if (typeof value === 'number') {
        if (value === 1)
            return true;
        if (value === 0)
            return false;
        return undefined;
    }
    if (typeof value !== 'string')
        return undefined;
    const text = value.trim().toLowerCase();
    if (text === '1' || text === 'true' || (allowYesNoOnOff && (text === 'on' || text === 'yes'))) {
        return true;
    }
    if (text === '0' || text === 'false' || text === 'off' || text === 'no') {
        return false;
    }
    return undefined;
}
function readExplicitFalsePreferredBoolean(source, keys, allowYesNoOnOff) {
    let sawTrue = false;
    for (const key of keys) {
        if (source instanceof URLSearchParams) {
            for (const value of source.getAll(key)) {
                const parsed = parseBooleanSetting(value, allowYesNoOnOff);
                if (parsed === false)
                    return false;
                if (parsed === true)
                    sawTrue = true;
            }
        }
        else if (Object.hasOwn(source, key)) {
            const parsed = parseBooleanSetting(source[key], allowYesNoOnOff);
            if (parsed === false)
                return false;
            if (parsed === true)
                sawTrue = true;
        }
    }
    return sawTrue ? true : undefined;
}
function readFirstSetting(source, keys) {
    for (const key of keys) {
        if (source instanceof URLSearchParams) {
            const value = source.get(key);
            if (value !== null)
                return value;
        }
        else if (Object.hasOwn(source, key) && source[key] !== undefined && source[key] !== null) {
            return source[key];
        }
    }
    return undefined;
}
function readFirstNonEmptyQuery(query, keys) {
    for (const key of keys) {
        const value = query.get(key);
        if (value !== null && value.trim())
            return value;
    }
    return null;
}
function parseIpVersion(value) {
    if (typeof value !== 'string')
        return undefined;
    const normalized = value.trim().toLowerCase();
    return VALID_IP_VERSIONS.has(normalized) ? normalized : undefined;
}
/**
 * Parses Hysteria2 hop-interval values into whole-second Mihomo strings:
 * e.g. `17`, `17s`, `15-30`, `15s-30s`, `0`.
 */
export function parseHysteria2HopInterval(value) {
    const match = /^(\d+)s?(?:\s*-\s*(\d+)s?)?$/i.exec(value?.trim() ?? '');
    if (!match)
        return undefined;
    const start = Number(match[1]);
    const end = Number(match[2] ?? match[1]);
    // Mihomo stores hop-interval as a Go duration (int64 nanoseconds, max ~9.22e9 s).
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start || end > 9_223_372_036) {
        return undefined;
    }
    return match[2] === undefined ? String(start) : `${start}-${end}`;
}
/**
 * Parses Hysteria2 bandwidth values (`up`/`down`) and converts fractional rates
 * (e.g. `1.5 Gbps`, `0.5`) to equivalent integer units that Mihomo accepts (`1500 Mbps`, `500 Kbps`).
 */
export function parseHysteria2Bandwidth(value) {
    const match = /^(\d{1,19})(?:\.(\d{1,12}))?\s*(?:([KMGT]?)(b|B)ps)?$/i.exec(value?.trim() ?? '');
    if (!match)
        return undefined;
    const prefixes = ['', 'K', 'M', 'G', 'T'];
    const unitChar = match[4] === undefined ? 'M' : (match[3] ?? '').toUpperCase();
    let unit = prefixes.indexOf(unitChar);
    if (unit < 0)
        return undefined;
    const fraction = (match[2] ?? '').replace(/0+$/, '');
    const steps = Math.ceil(fraction.length / 3);
    if (steps > unit)
        return undefined;
    unit -= steps;
    const amount = BigInt((match[1] ?? '0') + fraction.padEnd(steps * 3, '0'));
    if (amount * 1000n ** BigInt(unit) > (1n << 64n) - 1n)
        return undefined;
    if (value && /^\d+(?:\s*[KMGT]?[Bb]ps)?$/.test(value))
        return value;
    if (!fraction && !match[4])
        return amount.toString();
    return `${amount.toString()} ${prefixes[unit]}${match[4] ?? 'b'}ps`;
}
function parseEchOptions(uri) {
    // URLSearchParams decodes '+' as space; accept both literal '+' and '%2B'.
    const value = uri.searchParams.get('ech')?.replaceAll(' ', '+');
    if (!value)
        return undefined;
    const doh = /^(?:([^+]+)\+)?(https:\/\/.+)$/i.exec(value);
    if (doh) {
        const name = (doh[1] || uri.searchParams.get('sni') || uri.hostname)
            .toLowerCase()
            .replace(/\.$/, '');
        if (name.length > 253 || !/^[a-z\d_-]{1,63}(?:\.[a-z\d_-]{1,63})*$/.test(name)) {
            return undefined;
        }
        try {
            const resolver = new URL(doh[2]);
            if (resolver.protocol !== 'https:' || resolver.username || resolver.password || resolver.hash) {
                return undefined;
            }
            return { enable: true, 'query-server-name': name };
        }
        catch {
            return undefined;
        }
    }
    try {
        const bytes = atob(value);
        const length = (bytes.charCodeAt(0) << 8) | bytes.charCodeAt(1);
        if (bytes.length >= 6 && length === bytes.length - 2) {
            return { enable: true, config: btoa(bytes) };
        }
    }
    catch {
        // Unrecognized ECH format: leave to converter.
    }
    return undefined;
}
function extractCommonParameters(source, tls) {
    const udp = readExplicitFalsePreferredBoolean(source, ['udp', 'udp-relay'], true);
    const skipVerify = tls
        ? readExplicitFalsePreferredBoolean(source, ['insecure', 'allowInsecure', 'skip-cert-verify', 'skip_cert_verify'], false)
        : undefined;
    const ipRaw = readFirstSetting(source, ['ip-version', 'ip_version', 'ipVersion']);
    const ipVersion = parseIpVersion(ipRaw);
    return {
        ...(udp !== undefined ? { udp } : {}),
        ...(skipVerify !== undefined ? { skipVerify } : {}),
        ...(ipVersion !== undefined ? { ipVersion } : {})
    };
}
/**
 * Parses a single share link into connection identity fields and recoverable Clash parameters.
 * Returns `undefined` when the link cannot be parsed or verified locally.
 */
export function parseSourceConnection(rawLine) {
    return readConnection(canonicalSourceLink(rawLine));
}
function canonicalSourceLink(rawLine) {
    // The 0.20.0 share-link registry recognizes ss://, including legacy Base64.
    return rawLine.trim().replace(/^shadowsocks:\/\//i, 'ss://');
}
// Retain parsed bodies only for the duration of a single preparation step.
export function prepareSourceCopy(line) {
    const copy = prepareHysteria2Copy(line) ?? { link: canonicalSourceLink(line) };
    const connection = readConnection(copy.link, copy);
    return { link: copy.link, mark: copy.mark, connection };
}
function readConnection(line, copy) {
    if (!/^[a-z][a-z\d+.-]*:\/\//i.test(line))
        return undefined;
    try {
        if (/^vmess:\/\//i.test(line)) {
            const encoded = line.slice('vmess://'.length).split('#', 1)[0] ?? '';
            const json = JSON.parse(decodeBase64Utf8(encoded));
            if (!isRecord(json))
                return undefined;
            const portStr = String(json.port ?? '').trim();
            if (typeof json.add !== 'string'
                || typeof json.id !== 'string'
                || !json.id.trim()
                || !isValidPort(portStr)) {
                return undefined;
            }
            const server = normalizeHost(json.add);
            if (!server)
                return undefined;
            const tls = json.tls === 'tls' || json.tls === true;
            if (copy)
                copy.mark = label => markVmess(json, label);
            return {
                type: 'vmess',
                server,
                port: String(Number(portStr)),
                credential: json.id.toLowerCase(),
                name: String(json.ps ?? ''),
                ...extractCommonParameters(json, tls)
            };
        }
        if (/^ssr:\/\//i.test(line)) {
            const encoded = line.slice('ssr://'.length).split('#', 1)[0] ?? '';
            const decoded = decodeBase64Utf8(encoded);
            const separator = decoded.indexOf('/?');
            const connection = separator < 0 ? decoded : decoded.slice(0, separator);
            const query = separator < 0 ? '' : decoded.slice(separator + 2);
            const parts = /^(.*):(\d+):([^:]+):([^:]+):([^:]+):([^:]+)$/.exec(connection);
            if (!parts || !isValidPort(parts[2]))
                return undefined;
            const server = normalizeHost(parts[1]);
            if (!server)
                return undefined;
            const params = new URLSearchParams(query);
            const remarks = params.get('remarks');
            let name = readFragmentName(line);
            if (remarks) {
                try {
                    name = decodeBase64Utf8(remarks);
                }
                catch {
                    // Keep fallback display name.
                }
            }
            if (copy)
                copy.mark = label => markSsr(connection, params, label);
            return {
                type: 'ssr',
                server,
                port: String(Number(parts[2])),
                credential: `${parts[4].toLowerCase()}\0${decodeBase64Utf8(parts[6])}`,
                name,
                ...extractCommonParameters(params, false)
            };
        }
        const core = line.split('#', 1)[0] ?? '';
        if (/^sudoku:\/\//i.test(core) && !core.includes('@')) {
            const payload = decodeSudokuShortLink(line);
            if (!payload?.key || (typeof payload.port !== 'string' && typeof payload.port !== 'number')) {
                return undefined;
            }
            const server = normalizeHost(payload.server);
            const port = String(payload.port).trim();
            if (!server || !isValidPort(port))
                return undefined;
            return {
                type: 'sudoku',
                server,
                port: String(Number(port)),
                credential: payload.key,
                name: readFragmentName(line) || payload.name
            };
        }
        const isLegacySs = /^ss:\/\//i.test(line) && !core.includes('@');
        const decodedLegacySs = isLegacySs ? decodeBase64Utf8(core.slice('ss://'.length)) : undefined;
        const legacySeparator = decodedLegacySs?.lastIndexOf('@') ?? -1;
        if (isLegacySs && legacySeparator < 1)
            return undefined;
        const uri = copy?.uri ?? new URL(isLegacySs ? `ss://${decodedLegacySs.slice(legacySeparator + 1)}` : line);
        const protocol = uri.protocol.slice(0, -1).toLowerCase();
        const type = normalizeProtocolType(protocol);
        // HTTP proxy identities can be parsed separately. A web URL in a list
        // of share links would be silently dropped by subconverter-ng 0.20.0.
        if (!URL_PROXY_TYPES.has(type) || (copy && type === 'http'))
            return undefined;
        const server = normalizeHost(uri.hostname);
        if (!server)
            return undefined;
        const security = (uri.searchParams.get('security') ?? uri.searchParams.get('tls') ?? '').toLowerCase();
        const tls = TLS_PROTOCOLS.has(type) || protocol === 'https' || ['tls', '1', 'true'].includes(security);
        // TLS alone does not supply a missing port to the converter.
        const port = uri.port || (type === 'hysteria2' || protocol === 'https' ? '443' : protocol === 'http' ? '80' : '');
        if (!isValidPort(port))
            return undefined;
        const user = safeDecodeURIComponent(uri.username);
        const password = safeDecodeURIComponent(uri.password);
        if ((type === 'shadowquic' || type === 'tuic') && (!user || !password || user.includes('\0') || password.includes('\0'))) {
            return undefined;
        }
        if (['sudoku', 'snell', 'trojan', 'anytls', 'ssh'].includes(type) && !user)
            return undefined;
        let credential;
        if (type === 'ss') {
            const ssAuth = isLegacySs
                ? decodedLegacySs.slice(0, legacySeparator)
                : uri.password
                    ? `${user}:${password}`
                    : decodeBase64Utf8(user);
            const separator = ssAuth.indexOf(':');
            if (separator < 1 || separator === ssAuth.length - 1)
                return undefined;
            credential = `${ssAuth.slice(0, separator).toLowerCase()}\0${ssAuth.slice(separator + 1)}`;
        }
        else if (type === 'hysteria') {
            credential = uri.searchParams.get('auth') || user;
        }
        else if (isHysteria2Protocol(type)) {
            const userinfo = password ? `${user}:${password}` : user;
            credential = userinfo || (uri.searchParams.get('auth') ?? '');
        }
        else if (type === 'sudoku' || type === 'snell') {
            credential = user;
        }
        else if (type === 'vless') {
            credential = user.toLowerCase();
        }
        else if (type === 'tuic') {
            credential = `${user.toLowerCase()}\0${password}`;
        }
        else if (type === 'http' || type === 'socks5' || type === 'shadowquic' || type === 'ssh') {
            credential = `${user}\0${password}`;
        }
        else {
            credential = password ? `${user}:${password}` : user;
        }
        if (!credential)
            return undefined;
        // Reality still requires an explicit port, even when reading TLS flags.
        const common = extractCommonParameters(uri.searchParams, tls || (type === 'vless' && security === 'reality'));
        let hysteria2Pin;
        let hysteria2HopInterval;
        let hysteria2Up;
        let hysteria2Down;
        if (isHysteria2Protocol(type)) {
            const query = uri.searchParams;
            hysteria2Pin = copy?.uri ? copy.pin : readHysteria2Pin(query);
            const interval = parseHysteria2HopInterval(readFirstNonEmptyQuery(query, ['hop-interval', 'hop_interval', 'hopInterval']));
            if (interval !== undefined) {
                hysteria2HopInterval = interval;
            }
            hysteria2Up = parseHysteria2Bandwidth(readFirstNonEmptyQuery(query, ['up', 'upmbps', 'up_mbps']));
            hysteria2Down = parseHysteria2Bandwidth(readFirstNonEmptyQuery(query, ['down', 'downmbps', 'down_mbps']));
        }
        const echOpts = (type === 'vless' || type === 'trojan') ? parseEchOptions(uri) : undefined;
        return {
            type,
            server,
            port: String(Number(port)),
            credential,
            name: parseNodeDisplayName(line, ''),
            ...common,
            ...(hysteria2Pin !== undefined ? { hysteria2Pin } : {}),
            ...(hysteria2HopInterval !== undefined ? { hysteria2HopInterval } : {}),
            ...(hysteria2Up !== undefined ? { hysteria2Up } : {}),
            ...(hysteria2Down !== undefined ? { hysteria2Down } : {}),
            ...(echOpts !== undefined ? { echOpts } : {})
        };
    }
    catch {
        return undefined;
    }
}
export function extractConvertedProxyConnection(proxy) {
    const type = normalizeProtocolType(String(proxy.type ?? ''));
    if (!type || LOCAL_PROXY_TYPES.has(type) || typeof proxy.server !== 'string')
        return null;
    let port = proxy.port !== undefined && proxy.port !== null ? String(proxy.port) : '';
    if (!port && isHysteria2Protocol(type)) {
        const normalized = normalizePortList(proxy.ports);
        if (normalized) {
            port = String(firstPortInList(normalized));
        }
    }
    if (!isValidPort(port))
        return null;
    const server = normalizeHost(proxy.server);
    if (!server)
        return null;
    return {
        type,
        server,
        port: String(Number(port)),
        name: String(proxy.name ?? ''),
        credential: extractConvertedProxyCredential(type, proxy)
    };
}
function extractConvertedProxyCredential(type, proxy) {
    if (type === 'ss' || type === 'ssr') {
        return `${String(proxy.cipher ?? '').toLowerCase()}\0${String(proxy.password ?? '')}`;
    }
    if (type === 'vless' || type === 'vmess') {
        return String(proxy.uuid ?? '').toLowerCase();
    }
    if (type === 'tuic') {
        return `${String(proxy.uuid ?? '').toLowerCase()}\0${String(proxy.password ?? '')}`;
    }
    if (type === 'sudoku') {
        return String(proxy.key ?? '');
    }
    if (type === 'snell') {
        return String(proxy.psk ?? '');
    }
    if (type === 'http' || type === 'socks5' || type === 'shadowquic' || type === 'ssh') {
        return `${String(proxy.username ?? '')}\0${String(proxy.password ?? '')}`;
    }
    if (type === 'hysteria') {
        return String(proxy['auth-str'] ?? proxy.auth_str ?? '');
    }
    return String(proxy.password ?? '');
}
export function connectionIdentityKey(node) {
    return JSON.stringify([node.type, node.server, Number(node.port), node.credential]);
}
export function diffConnectionIdentity(expected, actual) {
    const fields = [];
    if (expected.type !== actual.type)
        fields.push('protocol');
    if (expected.server !== actual.server)
        fields.push('server');
    if (Number(expected.port) !== Number(actual.port))
        fields.push('port');
    if (expected.credential !== actual.credential)
        fields.push('credentials');
    return fields;
}
export function describeUnverifiedSourceLine(line) {
    const protocol = /^[a-z][a-z\d+.-]{0,31}(?=:\/\/)/i.exec(line.trim())?.[0]?.toUpperCase();
    if (!protocol)
        return '无法识别分享链接的协议，请检查链接开头';
    const type = normalizeProtocolType(protocol);
    if (type === 'vmess')
        return 'VMess 分享内容无法核对，请检查编码、地址、端口和 UUID';
    if (type === 'ssr' || type === 'sudoku')
        return `${protocol} 分享内容无法核对，请检查编码、地址、端口和凭据`;
    if (type === 'http')
        return '请提供单条节点分享链接，不能直接使用 HTTP 或 HTTPS 地址';
    if (!URL_PROXY_TYPES.has(type))
        return `暂时无法核对 ${protocol} 协议的分享链接`;
    try {
        const url = new URL(line);
        if (!url.hostname)
            return `${protocol} 缺少服务器地址`;
        if (!url.port && type !== 'hysteria2') {
            const label = type === 'vless' && url.searchParams.get('security') === 'reality' ? 'VLESS Reality' : protocol;
            return `${label} 缺少明确端口，请填写线路实际使用的端口`;
        }
        if (type === 'vless' && !url.username)
            return 'VLESS 缺少 UUID';
        if (type === 'tuic')
            return 'TUIC 无法核对，请检查 UUID 和密码';
        if (type === 'shadowquic')
            return 'ShadowQUIC 无法核对，请检查用户名和密码';
        if (type === 'ss')
            return 'SS 无法核对，请检查加密方式和密码';
        if (!url.username)
            return `${protocol} 缺少密码或认证信息`;
    }
    catch {
        return `${protocol} 地址或端口格式无法识别`;
    }
    return `${protocol} 分享链接暂无法核对，请检查端口和链接写法，或重新导出线路`;
}
