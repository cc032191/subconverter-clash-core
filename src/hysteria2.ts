import { SubconverterCoreError } from './errors.js';

export interface Hysteria2PortSettings {
  uri: URL;
  originalPort: string | undefined;
  portRange: string | undefined;
  queryRange: string | undefined;
  ports: string | undefined;
  needsFixedPort: boolean;
}

export function isHysteria2Protocol(type: string): boolean {
  const lower = type.toLowerCase();
  return lower === 'hysteria2' || lower === 'hy2';
}

export function normalizePortList(value: unknown): string | undefined {
  if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'bigint') {
    return undefined;
  }
  const ports: string[] = [];
  for (const item of String(value).split(/[,/]/)) {
    const bounds = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(item.trim());
    if (!bounds) return undefined;
    const start = Number(bounds[1]);
    const end = Number(bounds[2] ?? bounds[1]);
    if (start < 1 || end < start || end > 65535) return undefined;
    ports.push(bounds[2] === undefined ? String(start) : `${start}-${end}`);
  }
  return ports.length > 0 ? ports.join(',') : undefined;
}

export function firstPortInList(ports: string): number {
  return Number(ports.split(/[-,]/, 1)[0]);
}

// Some panels leave one trailing separator. Empty interior items still fail validation.
function cleanQueryPorts(value: string): string {
  return value.trimEnd().replace(/,$/, '');
}

function parseQueryPorts(
  uri: URL,
  strict: boolean
): { range: string | undefined; key: 'mport' | 'ports' | undefined } {
  let range: string | undefined;
  let sourceKey: 'mport' | 'ports' | undefined;
  for (const key of ['mport', 'ports'] as const) {
    for (const raw of uri.searchParams.getAll(key)) {
      if (!raw.trim()) continue;
      const normalized = normalizePortList(cleanQueryPorts(raw));
      if (!normalized) {
        if (!strict) return { range: undefined, key: undefined };
        throw new SubconverterCoreError(
          'hysteria2_ports_invalid',
          `Hysteria2 的 ${key} 端口无效，端口须在 1～65535 之间，范围起点不能大于终点`
        );
      }
      if (range && range !== normalized) {
        if (!strict) return { range: undefined, key: undefined };
        throw new SubconverterCoreError(
          'hysteria2_ports_conflict',
          sourceKey === key
            ? `Hysteria2 的 ${key} 存在冲突范围 ${range} 与 ${normalized}，请核对跳端口设置`
            : `Hysteria2 的 ${sourceKey} 范围 ${range} 与 ${key} 范围 ${normalized} 冲突，请核对两处的跳端口设置`
        );
      }
      range = normalized;
      sourceKey ??= key;
    }
  }
  return { range, key: sourceKey };
}

export function readHysteria2Ports(uri: URL): string | undefined {
  return parseQueryPorts(uri, false).range;
}

export function parseHysteria2PortSettings(line: string): Hysteria2PortSettings | undefined {
  if (!/^(?:hysteria2|hy2):\/\//i.test(line)) return undefined;
  const match = /^((?:hysteria2|hy2):\/\/(?:[^/?#]*@)?(?:\[[^\]]+\]|[^:/?#@]+))(?::([^/?#]+))?([/?#].*)?$/i.exec(line);
  const addressPorts = match ? normalizePortList(match[2] ?? '443') : undefined;
  if (!match || !addressPorts) {
    throw new SubconverterCoreError('hysteria2_ports_invalid', 'Hysteria2 地址端口或范围无效');
  }

  const [, host, originalPort, suffix = ''] = match;
  const startPort = firstPortInList(addressPorts);
  const portRange = /[-,]/.test(addressPorts) ? addressPorts : undefined;

  let uri: URL;
  try {
    uri = new URL(`${host}:${startPort}${suffix}`);
  } catch {
    throw new SubconverterCoreError('hysteria2_url_invalid', 'Hysteria2 节点地址无效');
  }

  const { range: queryRange, key: queryKey } = parseQueryPorts(uri, true);
  if (portRange && queryRange && portRange !== queryRange) {
    throw new SubconverterCoreError(
      'hysteria2_ports_conflict',
      `Hysteria2 地址范围 ${portRange} 与 ${queryKey ?? 'ports'} 范围 ${queryRange} 冲突，请核对两处的跳端口设置`
    );
  }

  const ports = portRange ?? queryRange;
  const needsFixedPort = Boolean(portRange || !originalPort);
  return { uri, originalPort, portRange, queryRange, ports, needsFixedPort };
}

const SHA256_FINGERPRINT_PATTERN = /^(?:[a-f0-9]{64}|[a-f0-9]{2}(?::[a-f0-9]{2}){31})$/i;

export function normalizeSha256Fingerprint(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!SHA256_FINGERPRINT_PATTERN.test(trimmed)) return undefined;
  return trimmed.replaceAll(':', '').toLowerCase();
}

// Follow subconverter-ng's pinSHA256 precedence. Never downgrade a malformed
// or conflicting active pin to an unpinned connection.
export function readHysteria2Pin(query: URLSearchParams): string | undefined {
  for (const key of ['pinSHA256', 'fingerprint']) {
    let first: string | undefined;
    let canonical: string | undefined;
    for (const raw of query.getAll(key)) {
      const value = raw.trim();
      if (!value) continue;
      const normalized = normalizeSha256Fingerprint(value);
      if (!normalized) {
        throw new SubconverterCoreError('hysteria2_pin_invalid', `Hysteria2 的 ${key} 证书指纹无效，请填写 SHA-256 指纹`);
      }
      if (canonical && canonical !== normalized) {
        throw new SubconverterCoreError('hysteria2_pin_conflict', `Hysteria2 的 ${key} 证书指纹重复且不一致`);
      }
      first ??= value;
      canonical = normalized;
    }
    if (first) return first;
  }
  return undefined;
}

function decodeQueryComponent(value: string): string {
  try {
    return decodeURIComponent(value.replaceAll('+', ' '));
  } catch {
    return value;
  }
}

const placeholderKeys = ['mport', 'ports', 'pinSHA256', 'fingerprint'];

function cleanQueryPart(part: string): string[] {
  const eq = part.indexOf('=');
  const key = decodeQueryComponent(eq < 0 ? part : part.slice(0, eq));
  if (!placeholderKeys.includes(key)) return [part];
  const value = eq < 0 ? '' : decodeQueryComponent(part.slice(eq + 1));
  if (!value.trim()) return [];
  if ((key === 'mport' || key === 'ports') && value.trimEnd().endsWith(',')) {
    return [key + '=' + cleanQueryPorts(value).trim()];
  }
  return [part];
}

/**
 * Prepares a Hysteria2 share link for subconverter-ng:
 * - If the port is omitted, defaults to :443 (per Hysteria2 URI spec).
 * - If the authority contains a port range (e.g. :20000-20100), splits it into
 *   the first fixed port plus ?mport=20000-20100.
 * - Validates certificate pins and drops blank port and pin placeholders
 *   so Go's url.Values.Get can see a later valid value.
 * - Otherwise returns the original link untouched.
 */
export function prepareHysteria2ClashLink(line: string): string {
  return prepareHysteria2Copy(line)?.link ?? line;
}

/** Validate the effective pin before any link can be passed through unmarked. */
export function prepareHysteria2Copy(line: string) {
  const settings = parseHysteria2PortSettings(line);
  if (!settings) return undefined;
  const pin = readHysteria2Pin(settings.uri.searchParams);
  return { link: formatHysteria2ClashLink(line, settings), uri: settings.uri, pin };
}

function formatHysteria2ClashLink(line: string, settings: Hysteria2PortSettings): string {
  const { uri, ports } = settings;
  // Go's net/url ignores query arguments containing literal semicolons.
  // Escape only the query credential in the temporary converter copy.
  const fixAuth = !uri.username && uri.search.includes(';') && uri.searchParams.has('auth');
  const cleanQuery = placeholderKeys.some(
    key => uri.searchParams.getAll(key).some(value =>
      !value.trim() || ((key === 'mport' || key === 'ports') && value.trimEnd().endsWith(',')))
  );
  if (!settings.needsFixedPort && !fixAuth && !cleanQuery) return line;
  if (fixAuth || cleanQuery) {
    const parts = uri.search.slice(1).split('&').flatMap(part => {
      if (fixAuth && part.startsWith('auth=')) return [part.replaceAll(';', '%3B')];
      return cleanQuery ? cleanQueryPart(part) : [part];
    });
    uri.search = parts.join('&');
  }
  if (settings.needsFixedPort && ports) {
    uri.searchParams.set('mport', ports);
  }
  return uri.href;
}
