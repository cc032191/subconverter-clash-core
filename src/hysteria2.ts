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

function parseQueryPorts(uri: URL, strict: boolean): string | undefined {
  let range: string | undefined;
  for (const key of ['mport', 'ports']) {
    const values = uri.searchParams.getAll(key);
    if (!values.length) continue;
    const normalized = values.length === 1 ? normalizePortList(values[0]) : undefined;
    if (!normalized) {
      if (!strict) return undefined;
      throw new SubconverterCoreError(
        'hysteria2_ports_invalid',
        `Hysteria2 的 ${key} 只能填写一次，端口须在 1～65535 之间，范围起点不能大于终点`
      );
    }
    if (range && range !== normalized) {
      if (!strict) return undefined;
      throw new SubconverterCoreError(
        'hysteria2_ports_conflict',
        `Hysteria2 的 mport 范围 ${range} 与 ports 范围 ${normalized} 冲突，请核对两处的跳端口设置`
      );
    }
    range = normalized;
  }
  return range;
}

export function readHysteria2Ports(uri: URL): string | undefined {
  return parseQueryPorts(uri, false);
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

  const queryRange = parseQueryPorts(uri, true);
  if (portRange && queryRange && portRange !== queryRange) {
    const key = uri.searchParams.has('mport') ? 'mport' : 'ports';
    throw new SubconverterCoreError(
      'hysteria2_ports_conflict',
      `Hysteria2 地址范围 ${portRange} 与 ${key} 范围 ${queryRange} 冲突，请核对两处的跳端口设置`
    );
  }

  const ports = portRange ?? queryRange;
  const needsFixedPort = Boolean(portRange || !originalPort);
  return { uri, originalPort, portRange, queryRange, ports, needsFixedPort };
}

/**
 * Prepares a Hysteria2 share link for subconverter-ng:
 * - If the port is omitted, defaults to :443 (per Hysteria2 URI spec).
 * - If the authority contains a port range (e.g. :20000-20100), splits it into
 *   the first fixed port plus ?mport=20000-20100.
 * - Otherwise returns the original link untouched.
 */
export function prepareHysteria2ClashLink(line: string): string {
  const settings = parseHysteria2PortSettings(line);
  if (!settings || !settings.needsFixedPort) return line;
  const { uri, ports } = settings;
  if (ports) {
    uri.searchParams.set('mport', ports);
  }
  return uri.href;
}
