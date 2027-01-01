import { parse, stringify } from 'yaml';
import type { ClashCoverage, ClashMissingSource } from './coverage.js';
import { isRecord, sanitizeSingleLineText } from './encoding.js';
import { SubconverterCoreError, type SubconverterCoreErrorCode } from './errors.js';
import { normalizePortList, normalizeSha256Fingerprint } from './hysteria2.js';
import { nodeSourceLines, sourceLabel, sourceProtocol } from './input.js';
import {
  createClashMarkerPattern,
  createClashMarkerPrefix,
  createClashMarkerPresencePattern,
  formatClashMarker,
  formatMarkedNodeName,
  injectClashMarkerIntoLink
} from './markers.js';
import {
  describeUnverifiedSourceLine,
  diffConnectionIdentity,
  extractConvertedProxyConnection,
  hasEmbeddedNodeLink,
  LOCAL_PROXY_TYPES,
  normalizeProtocolType,
  prepareSourceCopy,
  UDP_DEFAULT_PROTOCOLS,
  type ParsedSourceConnection
} from './source.js';

/**
 * Bump this version whenever core Clash rendering/post-processing semantics change
 * so both consumers automatically invalidate cached Clash profiles.
 */
export const CLASH_RENDERER_VERSION = 19;

const KEEP_CONVERTER_UDP = new Set(['hysteria', 'hysteria2', 'tuic', 'shadowquic', 'sudoku']);

const CLASH_BUILTINS = new Set([
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'PASS',
  'COMPATIBLE',
  'GLOBAL',
  'DNS'
]);

const CLASH_SELECTOR_NAME = /^[\p{P}\p{S}\s\uFE0F]*(?:节点选择|国外媒体|电报信息|漏网之鱼)$/u;
const CLASH_DIRECT_NAME = /^[\p{P}\p{S}\s\uFE0F]*(?:全球)?直连$/u;

export interface ClashMarkerEntry {
  /** 0-based index in the input line list. */
  lineIndex: number;
  /** 1-based position among node lines, including locally skipped nodes. */
  sourcePosition: number;
  marker: string;
  connection: ParsedSourceConnection;
  labeledName: string;
}

export interface SkippedClashSource extends ClashMissingSource {
  code: SubconverterCoreErrorCode;
  protocol: string;
  reason: string;
}

export interface ClashMarkers {
  prefix: string;
  /** Keyed by marker token (e.g. `_123456789012345_1_`). */
  entries: ReadonlyMap<string, ClashMarkerEntry>;
  /** Rejected input nodes keyed by zero-based physical line index. */
  skipped?: ReadonlyMap<number, SkippedClashSource>;
}

export interface PreparedClashSource {
  sourceText: string;
  clashMarkers: ClashMarkers | undefined;
}

export interface PrepareClashSourceOptions {
  /** Optional deterministic marker prefix (primarily for tests). */
  markerPrefix?: string;
}

export interface ProcessClashProfileOptions {
  /** Original raw source text before filtering or marking. Only empty input permits a notice-only profile. */
  sourceText: string;
  /** Markers produced by `prepareClashConverterSource`. */
  clashMarkers?: ClashMarkers;
  /** Remove the top-level `dns` section so clients manage DNS themselves. Defaults to `true`. */
  stripDns?: boolean;
  /**
   * Reorder top-level `proxies` to match the original source input order.
   * Useful when consumers want deterministic source ordering regardless of converter sorting.
   * Defaults to `false`.
   */
  preserveSourceOrder?: boolean;
  /**
   * Require at least one routing surface (`proxy-groups`, `rules`, or `rule-providers`).
   * Defaults to `true`.
   */
  requireRoutingSurface?: boolean;
  /**
   * Allow empty `proxies` when `sourceText` has no non-empty lines (e.g. notice-only collections).
   * Defaults to `false`.
   */
  allowEmptyNodes?: boolean;
  /** Require an explicit proxies array and report missing entries as a count mismatch. */
  requireDirectProxies?: boolean;
  /**
   * Optional upper bound on top-level `proxies` entries. Throws `clash_node_count_mismatch`
   * when exceeded.
   */
  maxDirectProxies?: number;
  /**
   * Optional hook invoked on the finalized top-level `proxies` and `proxy-groups` sections
   * (after marker removal, parameter restoration, DNS stripping, and selector cleanup) before
   * serializing the final YAML document once.
   */
  transformSections?: ClashSectionTransform;
  /** Maximum YAML aliases to expand. Defaults to `1000`. */
  maxAliasCount?: number;
}

export interface ClashTransformedSections {
  proxies?: Record<string, unknown>[];
  proxyGroups?: unknown[];
}

export type ClashSectionTransform = (sections: {
  proxies: Record<string, unknown>[];
  proxyGroups: unknown[];
}) => ClashTransformedSections | void;

export interface ClashConversionResult {
  body: string;
  coverage: ClashCoverage | null;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

export function prepareClashConverterSource(
  sourceText: string,
  options: PrepareClashSourceOptions = {}
): PreparedClashSource {
  const prefix = options.markerPrefix ?? createClashMarkerPrefix();
  const entries = new Map<string, ClashMarkerEntry>();
  const skipped = new Map<number, SkippedClashSource>();
  const taggedLines: string[] = [];

  for (const { lineIndex, sourcePosition, data } of nodeSourceLines(sourceText)) {
    let copy: ReturnType<typeof prepareSourceCopy>;
    const joined = hasEmbeddedNodeLink(data);
    try {
      if (joined) throw new SubconverterCoreError('clash_source_node_invalid', '同一行包含多个节点链接');
      copy = prepareSourceCopy(data);
      if (!copy.connection) {
        throw new SubconverterCoreError('clash_source_node_invalid', describeUnverifiedSourceLine(data));
      }
    } catch (error) {
      // Only isolate input errors. Failures in marking, conversion and output validation still propagate.
      if (!(error instanceof SubconverterCoreError)
          || (error.code !== 'clash_source_node_invalid' && !error.code.startsWith('hysteria2_'))) throw error;
      skipped.set(lineIndex, {
        index: sourcePosition,
        name: joined ? `线路 ${sourcePosition}` : sourceLabel(data, sourcePosition),
        protocol: sourceProtocol(data) || 'other',
        code: error.code,
        reason: sanitizeSingleLineText(error.message, 191)
      });
      continue;
    }

    const { link: prepared, connection } = copy;
    const marker = formatClashMarker(prefix, lineIndex + 1);
    const labeledName = formatMarkedNodeName(connection.name || connection.server, prefix, lineIndex + 1);
    entries.set(marker, {
      lineIndex,
      sourcePosition,
      marker,
      connection,
      labeledName
    });
    taggedLines.push(copy.mark ? copy.mark(labeledName) : injectClashMarkerIntoLink(prepared, connection.type, labeledName));
  }

  if (!entries.size) {
    const first = skipped.entries().next().value;
    if (!first) return { sourceText, clashMarkers: undefined };
    const [sourceIndex, { index, code, protocol, reason }] = first;
    throw new SubconverterCoreError(code, `第 ${sourceIndex + 1} 行（第 ${index} 条节点）：${reason}`, {
      sourceIndex, nodeIndex: index, protocol, detail: reason
    });
  }
  return {
    sourceText: taggedLines.join('\n'),
    clashMarkers: { prefix, entries, ...(skipped.size ? { skipped } : {}) }
  };
}

function validateExplicitNodeServer(node: Record<string, unknown>): void {
  const type = normalizeProtocolType(String(node.type ?? ''));
  if (!LOCAL_PROXY_TYPES.has(type) && typeof node.server === 'string' && !node.server.trim()) {
    throw new SubconverterCoreError('clash_server_blank', '订阅转换失败');
  }
}

function readClashConfig(text: string, maxAliasCount: number): Record<string, unknown> {
  let config: unknown;
  try {
    config = parse(text, { merge: true, intAsBigInt: true, maxAliasCount, logLevel: 'error' });
  } catch {
    throw new SubconverterCoreError('clash_yaml_invalid', '订阅转换失败');
  }
  if (!isRecord(config)) throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  if (Object.hasOwn(config, 'proxy-providers')) {
    throw new SubconverterCoreError('clash_structure_invalid', '仅支持直接列在 proxies 中的节点');
  }
  return config;
}

// YAML aliases may share an object. Visit it once and reject references back to an ancestor.
function processValues(root: unknown, rename?: (text: string) => string): void {
  const finished = new WeakMap<object, boolean>();
  function walk(value: unknown): unknown {
    if (typeof value === 'string' && rename) return rename(value);
    if (!value || typeof value !== 'object') return value;
    if (finished.get(value) === false || Object.hasOwn(value, '<<')) {
      // A literal "<<" key could become an active merge key on serialization.
      throw new SubconverterCoreError('clash_yaml_invalid', 'YAML 包含循环引用或有歧义的合并键');
    }
    if (finished.has(value)) return value;
    finished.set(value, false);
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) value[i] = walk(value[i]);
    } else if (isRecord(value)) {
      for (const key of Object.keys(value)) value[key] = walk(value[key]);
    }
    finished.set(value, true);
    return value;
  }
  try {
    walk(root);
  } catch (error) {
    if (error instanceof SubconverterCoreError) throw error;
    throw new SubconverterCoreError('clash_yaml_invalid', '订阅转换失败');
  }
}

function rejectProviderReferences(group: Record<string, unknown>): void {
  if ((group.use !== undefined && (!Array.isArray(group.use) || group.use.length))
      || group['include-all-providers'] === true) {
    throw new SubconverterCoreError('clash_structure_invalid', '策略组不能引用节点提供者');
  }
}

type ClashEntry = Record<string, unknown> & { name: string; type: string };

function validateEntries(
  entries: unknown[],
  kind: 'proxy' | 'group',
  names: Set<string>,
  matcher: ReturnType<typeof createMarkerMatcher> | undefined
): asserts entries is ClashEntry[] {
  for (const entry of entries) {
    if (!isRecord(entry) || !isNonEmptyString(entry.name) || !isNonEmptyString(entry.type)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    // A duplicate marker identifies the original line even if the name is also duplicated.
    if (kind === 'proxy') matcher?.registerProxy(entry);
    if (names.has(entry.name)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    validateExplicitNodeServer(entry);
    names.add(entry.name);
    if (kind === 'group') matcher?.reserveName(entry.name);
  }
}

function validateClashConfig(
  config: Record<string, unknown>,
  options: {
    allowEmptyNodes: boolean;
    requireRoutingSurface: boolean;
    requireDirectProxies: boolean;
    maxDirectProxies?: number;
    markers?: ClashMarkers;
  }
) {
  const proxies = config.proxies;
  const proxyGroups = config['proxy-groups'];
  const rules = config.rules;
  const ruleProviders = config['rule-providers'];

  if ((options.requireDirectProxies || proxies != null) && !Array.isArray(proxies)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  const nodes: unknown[] = proxies ?? [];
  // Only revisit names on a competing error. Direct lists historically report a
  // malformed name before count, duplicate marker or blank server errors.
  const checkDirectNames = () => {
    if (options.requireDirectProxies && nodes.some(item => !isRecord(item) || typeof item.name !== 'string')) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
  };
  if ((options.maxDirectProxies !== undefined && proxies != null && nodes.length > options.maxDirectProxies)
      || (options.requireDirectProxies && !options.allowEmptyNodes && nodes.length === 0)) {
    checkDirectNames();
    throw new SubconverterCoreError('clash_node_count_mismatch', '订阅转换失败');
  }
  if (proxyGroups !== undefined && proxyGroups !== null && !Array.isArray(proxyGroups)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  if (rules !== undefined && rules !== null && !Array.isArray(rules)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  if (ruleProviders !== undefined && ruleProviders !== null && !isRecord(ruleProviders)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }

  const hasRoutingSurface = (Array.isArray(proxyGroups) && proxyGroups.length > 0)
    || Array.isArray(rules)
    || (isRecord(ruleProviders) && Object.keys(ruleProviders).length > 0);

  if (!options.allowEmptyNodes && !nodes.length) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  if (options.requireRoutingSurface && !hasRoutingSurface) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }

  const groups: unknown[] = Array.isArray(proxyGroups) ? proxyGroups : [];
  const names = new Set<string>();
  const matcher = options.markers ? createMarkerMatcher(options.markers) : undefined;

  try {
    validateEntries(nodes, 'proxy', names, matcher);
  } catch (error) {
    if (error instanceof SubconverterCoreError && error.code !== 'clash_structure_invalid') checkDirectNames();
    throw error;
  }
  validateEntries(groups, 'group', names, matcher);

  for (const group of groups) {
    if (
      group.proxies !== undefined
      && (
        !Array.isArray(group.proxies)
        || group.proxies.some((name) => typeof name !== 'string' || (!names.has(name) && !CLASH_BUILTINS.has(name)))
      )
    ) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    rejectProviderReferences(group);
  }
  return { matcher, proxies: nodes, groups };
}

function validatePartialClashReferences(nodes: ClashEntry[], groups: ClashEntry[]): void {
  const names = new Set([
    ...CLASH_BUILTINS,
    ...nodes.map((node) => node.name),
    ...groups.map((group) => group.name)
  ]);

  const badDialer = nodes.some(({ 'dialer-proxy': target }) =>
    target != null && (typeof target !== 'string' || !names.has(target))
  );
  const emptyGroup = groups.some((group) => !(
    (Array.isArray(group.proxies) && group.proxies.length > 0)
    || group['include-all'] === true
    || group['include-all-proxies'] === true
    || (typeof group['empty-fallback'] === 'string' && names.has(group['empty-fallback']))
  ));

  if (badDialer || emptyGroup) {
    throw new SubconverterCoreError(
      'clash_partial_references_invalid',
      'Clash 部分线路的策略组或链路引用无效'
    );
  }
}

function sameBandwidth(converted: unknown, source: string): boolean {
  const raw = String(converted ?? '');
  if (raw === source) return true;
  if (!/^\d+(?:\s*[KMGT]?[Bb]ps)?$/.test(raw)) return false;
  const comparable = (rate: string) => rate.replace(/\s+/g, '').replace(/Mbps$/, '');
  return comparable(raw) === comparable(source);
}

function restoreProxyFields(
  proxy: Record<string, unknown>,
  original: ParsedSourceConnection,
  converted: ParsedSourceConnection
): Record<string, unknown> {
  const changes: Record<string, unknown> = {};

  // Keep the converter's UDP value (including omission) for native UDP protocols.
  if (!KEEP_CONVERTER_UDP.has(converted.type)) {
    if (original.udp !== undefined && proxy.udp !== original.udp) {
      changes.udp = original.udp;
    } else if (proxy.udp == null && UDP_DEFAULT_PROTOCOLS.has(converted.type)) {
      changes.udp = true;
    }
  }

  // Explicit verification wins. Never enable certificate skipping ourselves.
  if (original.skipVerify === false && proxy['skip-cert-verify'] !== false) {
    changes['skip-cert-verify'] = false;
  }

  if (original.ipVersion !== undefined && proxy['ip-version'] !== original.ipVersion) {
    changes['ip-version'] = original.ipVersion;
  }

  // Only a valid ports list in the converted node enables Hysteria2 hopping.
  if (original.hysteria2HopInterval !== undefined
      && String(proxy['hop-interval'] ?? '') !== original.hysteria2HopInterval
      && normalizePortList(proxy.ports) !== undefined) {
    changes['hop-interval'] = original.hysteria2HopInterval;
  }
  if (original.hysteria2Up !== undefined && !sameBandwidth(proxy.up, original.hysteria2Up)) {
    changes.up = original.hysteria2Up;
  }
  if (original.hysteria2Down !== undefined && !sameBandwidth(proxy.down, original.hysteria2Down)) {
    changes.down = original.hysteria2Down;
  }

  // ECH options: merge with existing converter ech-opts, removing mutually exclusive key.
  if (original.echOpts) {
    const currentEch = isRecord(proxy['ech-opts']) ? proxy['ech-opts'] : {};
    const unusedKey = original.echOpts.config === undefined ? 'config' : 'query-server-name';
    const needsEchUpdate = Object.hasOwn(currentEch, unusedKey)
      || Object.entries(original.echOpts).some(([key, value]) => currentEch[key] !== value);
    if (needsEchUpdate) {
      const merged: Record<string, unknown> = { ...currentEch, ...original.echOpts };
      delete merged[unusedKey];
      changes['ech-opts'] = merged;
    }
  }

  return Object.keys(changes).length > 0 ? { ...proxy, ...changes } : proxy;
}

function removeDirectChoices(groups: unknown[], proxies: unknown[]): unknown[] {
  // Identify references, not substrings in real node names or routing rules.
  const direct = new Set(['DIRECT']);
  for (const group of groups) {
    if (isRecord(group) && typeof group.name === 'string' && CLASH_DIRECT_NAME.test(group.name.trim())) {
      direct.add(group.name);
    }
  }
  for (const proxy of proxies) {
    if (isRecord(proxy) && proxy.type === 'direct' && typeof proxy.name === 'string') direct.add(proxy.name);
  }
  const updated = groups.map((group: unknown) => {
    if (
      !isRecord(group)
      || group.type !== 'select'
      || typeof group.name !== 'string'
      || !CLASH_SELECTOR_NAME.test(group.name.trim())
      || !Array.isArray(group.proxies)
      || !group.proxies.some(name => direct.has(name))
    ) {
      return group;
    }

    const members = group.proxies.filter(name => !direct.has(name));
    if (!members.length && !group['include-all'] && !group['include-all-proxies']) {
      throw new SubconverterCoreError('clash_no_real_nodes', '移除直连后策略组没有可选线路');
    }

    const next: Record<string, unknown> = { ...group, proxies: members };
    const selected = group['default-selected'];
    if (typeof selected === 'string' && direct.has(selected)) {
      const alternative = members.find(name => name !== group.name && !CLASH_BUILTINS.has(name));
      if (alternative) next['default-selected'] = alternative;
      else delete next['default-selected'];
    }
    return next;
  });
  return updated.some((group, index) => group !== groups[index]) ? updated : groups;
}

function createMarkerMatcher(markers: ClashMarkers) {
  const pattern = createClashMarkerPattern(markers.prefix);
  const markerPresent = createClashMarkerPresencePattern(markers.prefix);
  const reserved = new Set(CLASH_BUILTINS);
  const seen = new Set<string>();
  const markerByProxy = new WeakMap<Record<string, unknown>, string>();
  const matched = new Map<string, { convertedName: string; entry: ClashMarkerEntry }>();
  const renames = new Map<string, { originals: string[]; to: string }>();

  return {
    reserveName(name: string) {
      if (!markerPresent.test(name)) reserved.add(name);
    },

    // Index each occurrence, including aliases.
    registerProxy(proxy: Record<string, unknown>) {
      const name = proxy.name;
      if (typeof name !== 'string') return;
      const found = name.match(pattern);
      if (found?.length !== 1) {
        this.reserveName(name);
        return;
      }
      const marker = found[0]!;
      if (seen.has(marker)) {
        const entry = markers.entries.get(marker);
        throw new SubconverterCoreError('clash_node_marker_duplicate', '订阅转换失败', entry ? {
          sourceIndex: entry.lineIndex,
          nodeIndex: entry.sourcePosition,
          protocol: entry.connection.type
        } : undefined);
      }
      seen.add(marker);
      markerByProxy.set(proxy, marker);
    },

    match(node: ParsedSourceConnection, proxy: Record<string, unknown>): ClashMarkerEntry {
      const marker = markerByProxy.get(proxy);
      if (!marker && !markerPresent.test(node.name)) {
        throw new SubconverterCoreError('clash_node_marker_missing', 'Clash 转换结果中的线路缺少有效标识');
      }
      const entry = marker && markers.entries.get(marker);
      if (!entry) {
        throw new SubconverterCoreError('clash_node_marker_invalid', '订阅转换失败');
      }
      const mismatchFields = diffConnectionIdentity(entry.connection, node);
      if (
        entry.connection.hysteria2Pin !== undefined
        && normalizeSha256Fingerprint(proxy.fingerprint) !== normalizeSha256Fingerprint(entry.connection.hysteria2Pin)
      ) {
        mismatchFields.push('fingerprint');
      }
      if (mismatchFields.length > 0) {
        throw new SubconverterCoreError('clash_node_identity_mismatch', '订阅转换失败', {
          sourceIndex: entry.lineIndex,
          nodeIndex: entry.sourcePosition,
          protocol: entry.connection.type,
          fields: mismatchFields
        });
      }

      matched.set(marker, { convertedName: node.name, entry });
      return entry;
    },

    finalizeNames(orderedMarkers: readonly string[]): void {
      for (const marker of orderedMarkers) {
        const record = matched.get(marker);
        if (!record) continue;
        const { convertedName, entry } = record;
        const baseName = convertedName.replace(marker, '').trim() || entry.connection.name || entry.connection.server;
        let cleanName = baseName;
        for (let suffix = 2; reserved.has(cleanName); suffix++) {
          cleanName = `${baseName}（${suffix}）`;
        }
        reserved.add(cleanName);

        const originals = convertedName === entry.labeledName
          ? [convertedName]
          : [convertedName, entry.labeledName];
        renames.set(marker, { originals, to: cleanName });
      }
    },

    coverage(): ClashCoverage {
      const missing: ClashMissingSource[] = [];
      markers.skipped?.forEach(({ index, name, reason }) => missing.push({ index, name, reason }));

      const total = markers.entries.size + missing.length;
      if (matched.size !== markers.entries.size) {
        for (const [marker, entry] of markers.entries) {
          if (matched.has(marker)) continue;
          const index = entry.sourcePosition;
          const name = sanitizeSingleLineText(entry.connection.name, 191).trim() || `线路 ${index}`;
          missing.push({ index, name });
        }
        if (markers.skipped?.size) missing.sort((a, b) => a.index - b.index);
      }
      return { total, missing };
    },

    removeMarkers(text: string): string {
      if (!markerPresent.test(text)) return text;
      for (const match of text.matchAll(pattern)) {
        const rename = renames.get(match[0]);
        if (!rename) continue;
        for (const original of rename.originals) {
          if (text.includes(original)) {
            text = text.replaceAll(original, () => rename.to);
            break;
          }
        }
      }
      return text;
    }
  };
}

export function processClashProfile(
  converted: string,
  options: ProcessClashProfileOptions
): ClashConversionResult {
  const stripDns = options.stripDns ?? true;
  const preserveSourceOrder = options.preserveSourceOrder ?? false;
  const requireRoutingSurface = options.requireRoutingSurface ?? true;
  const allowEmptyNodes = options.allowEmptyNodes === true && !options.sourceText.trim();
  const requireDirectProxies = options.requireDirectProxies ?? false;
  const maxDirectProxies = options.maxDirectProxies;
  const maxAliasCount = options.maxAliasCount ?? 1000;

  const markers = options.clashMarkers;
  const config = readClashConfig(converted, maxAliasCount);
  const { matcher, proxies, groups } = validateClashConfig(config, {
    allowEmptyNodes,
    requireRoutingSurface,
    requireDirectProxies,
    maxDirectProxies,
    markers
  });

  let hasDirectRealNode = false;
  const indexedProxies: Array<{ order: number; marker?: string; proxy: Record<string, unknown> }> = [];

  for (const [position, proxy] of proxies.entries()) {
    const convertedNode = extractConvertedProxyConnection(proxy);
    if (!convertedNode) {
      if (markers && !LOCAL_PROXY_TYPES.has(normalizeProtocolType(String(proxy.type ?? '')))) {
        throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
      }
      indexedProxies.push({ order: Number.MAX_SAFE_INTEGER - proxies.length + position, proxy });
      continue;
    }
    hasDirectRealNode = true;
    if (!matcher) {
      indexedProxies.push({ order: position, proxy });
      continue;
    }
    const matched = matcher.match(convertedNode, proxy);
    const restored = restoreProxyFields(proxy, matched.connection, convertedNode);
    indexedProxies.push({ order: matched.lineIndex, marker: matched.marker, proxy: restored });
  }

  if (!hasDirectRealNode && !allowEmptyNodes) {
    throw new SubconverterCoreError('clash_no_real_nodes', '订阅转换失败：该客户端暂无兼容节点');
  }

  const coverage = matcher?.coverage() ?? null;
  if (coverage?.missing.length) validatePartialClashReferences(proxies, groups);

  if (preserveSourceOrder) indexedProxies.sort((a, b) => a.order - b.order);
  matcher?.finalizeNames(indexedProxies.flatMap(item => item.marker ? [item.marker] : []));
  const nextProxies = indexedProxies.map(item => item.proxy);
  if (Array.isArray(config.proxies)) config.proxies = nextProxies;
  const nextGroups = groups.length ? removeDirectChoices(groups, nextProxies) : groups;
  if (groups.length) config['proxy-groups'] = nextGroups;

  processValues(config, matcher?.removeMarkers);
  if (stripDns) delete config.dns;

  if (options.transformSections) {
    // Clone each entry independently so editing a group cannot change a shared alias.
    const updated = options.transformSections({
      proxies: nextProxies.map(proxy => structuredClone(proxy)),
      proxyGroups: nextGroups.map(group => structuredClone(group))
    });
    if (updated) {
      processValues(updated);
      if (updated.proxies) config.proxies = updated.proxies;
      if (updated.proxyGroups) {
        for (const group of updated.proxyGroups) {
          if (!isRecord(group)) throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
          rejectProviderReferences(group);
        }
        config['proxy-groups'] = removeDirectChoices(updated.proxyGroups, updated.proxies ?? nextProxies);
      }
    }
  }

  let body: string;
  try {
    body = stringify(config, { lineWidth: 0 });
  } catch {
    throw new SubconverterCoreError('clash_yaml_invalid', '订阅转换失败');
  }
  if (markers && createClashMarkerPresencePattern(markers.prefix).test(body)) {
    throw new SubconverterCoreError('clash_node_marker_in_output', '订阅转换失败');
  }
  return { body, coverage };
}
