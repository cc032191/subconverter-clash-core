import { NODE_LINE_BREAK, parseNodeDisplayName, sanitizeSingleLineText } from './encoding.js';
import { SubconverterCoreError } from './errors.js';
import { hasEmbeddedNodeLink, LOCAL_PROXY_TYPES, normalizeProtocolType } from './source.js';

export interface NodeSourceRow {
  /** Original share link, trimmed only at the ends. Contains credentials. */
  data: string;
  /** Zero-based physical line index, including blank and comment lines. */
  lineIndex: number;
  /** One-based position among node lines. */
  sourcePosition: number;
  type: string;
  name: string;
}

export function* nodeSourceLines(sourceText: string) {
  let sourcePosition = 0;
  for (const [lineIndex, line] of sourceText.split(NODE_LINE_BREAK).entries()) {
    const data = line.trim();
    if (!data || data.startsWith('#')) continue;
    yield { data, lineIndex, sourcePosition: ++sourcePosition };
  }
}

export function sourceProtocol(data: string): string {
  return /^[a-z][a-z\d+.-]{0,31}(?=:\/\/)/i.exec(data)?.[0]?.toLowerCase() ?? '';
}

export function sourceLabel(data: string, position: number): string {
  return sanitizeSingleLineText(parseNodeDisplayName(data), 191).trim() || `线路 ${position}`;
}

function formatError(data: string, type: string): string | undefined {
  if (!type) return '请检查节点链接的协议头';
  if (type === 'http') return '请提供单条节点分享链接，不能直接使用 HTTP 或 HTTPS 地址';
  if (LOCAL_PROXY_TYPES.has(type)) return '请提供远程节点分享链接';
  const payload = data.slice(data.indexOf('://') + 3).split(/[?#]/, 1)[0]!.trim();
  const endpoint = payload.slice(payload.lastIndexOf('@') + 1).trim();
  if (!endpoint || endpoint.startsWith(':') || /^\/+$/u.test(endpoint)) return '节点链接缺少连接信息';
  if (hasEmbeddedNodeLink(data)) return '检测到多条节点链接，请确保每行只有一条节点链接';
}

/** Check a decoded, one-link-per-line list without requiring Clash compatibility. */
export function parseNodeSourceForStorage(sourceText: string): NodeSourceRow[] {
  const rows: NodeSourceRow[] = [];
  for (const row of nodeSourceLines(sourceText)) {
    const protocol = sourceProtocol(row.data);
    const type = normalizeProtocolType(protocol);
    const detail = formatError(row.data, type);
    if (detail) {
      throw new SubconverterCoreError('clash_source_node_invalid', `第 ${row.lineIndex + 1} 行：${detail}`, {
        sourceIndex: row.lineIndex, nodeIndex: row.sourcePosition, protocol: protocol || 'other', detail
      });
    }
    rows.push({ ...row, type, name: sourceLabel(row.data, row.sourcePosition) });
  }
  if (!rows.length) throw new SubconverterCoreError('clash_source_node_invalid', '请至少填写一条节点链接');
  return rows;
}
