import { isAlias, isMap, isNode, isScalar, isSeq, parseDocument, visit, type Alias, type Document, type Node } from 'yaml';
import type { ClashCoverage, ClashMissingSource } from './coverage.js';
import {
  isRecord,
  sanitizeSingleLineText,
  sanitizeSurrogates
} from './encoding.js';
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
export const CLASH_RENDERER_VERSION = 17;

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
  /** Allow an explicit source flag to enable skip-cert-verify even if the converter did not. */
  restoreInsecure?: boolean;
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
  /**
   * Require top-level `proxies` to be an array containing at least one verified real proxy
   * (unless `allowEmptyNodes` is true). External or inline `proxy-providers` alone do not
   * satisfy this check, and YAML merge entries (`<<:`) inside `proxies` are materialized.
   * Defaults to `false`.
   */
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

function isHttpUrl(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Materializes any YAML aliases that reference anchors inside `targetNode`
 * before mutating or deleting `targetNode` in the document.
 */
export function preserveClashAliases(document: Document, targetNode: Node): void {
  const anchors = new Set<Node>();
  visit(targetNode, {
    Node(_key, node) {
      if (!isAlias(node) && node.anchor) {
        anchors.add(node);
      }
    }
  });
  if (anchors.size === 0) return;

  const originals = new Map<Alias, unknown>();
  try {
    visit(document, {
      Alias(_key, alias) {
        const resolved = alias.resolve(document);
        if (resolved && anchors.has(resolved)) {
          originals.set(alias, alias.toJS(document, { maxAliasCount: 1000 }));
        }
      }
    });
    visit(document, {
      Alias(_key, alias) {
        if (originals.has(alias)) {
          return document.createNode(originals.get(alias), { aliasDuplicateObjects: false });
        }
      }
    });
  } catch {
    throw new SubconverterCoreError('clash_alias_error', '订阅转换失败');
  }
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
    const baseName = sanitizeSurrogates(connection.name || connection.server);
    const labeledName = formatMarkedNodeName(baseName, prefix, lineIndex + 1);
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

function inlineProviders(value: unknown): Array<[string, Record<string, unknown> & { payload: unknown[] }]> {
  return (isRecord(value) ? Object.entries(value) : []).filter(
    (entry): entry is [string, Record<string, unknown> & { payload: unknown[] }] =>
      isRecord(entry[1]) && entry[1].type === 'inline' && Array.isArray(entry[1].payload)
  );
}

function hasClashProvider(value: unknown): boolean {
  return isRecord(value) && Object.values(value).some((provider) =>
    isRecord(provider) && (
      (provider.type === 'http' && isHttpUrl(provider.url))
      || (provider.type === 'file' && typeof provider.path === 'string' && provider.path.trim().length > 0)
      || (provider.type === 'inline' && Array.isArray(provider.payload)
        && provider.payload.some((proxy) => isRecord(proxy) && extractConvertedProxyConnection(proxy) !== null))
    )
  );
}

function readClashDocument(text: string, maxAliasCount: number) {
  const document = parseDocument(text, { merge: true, intAsBigInt: true });
  if (document.errors.length > 0) {
    throw new SubconverterCoreError('clash_yaml_invalid', '订阅转换失败');
  }
  try {
    const config: unknown = document.toJS({ maxAliasCount });
    if (!isRecord(config)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    return { document, config };
  } catch (error) {
    if (error instanceof SubconverterCoreError) throw error;
    throw new SubconverterCoreError('clash_yaml_invalid', '订阅转换失败');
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
): ReturnType<typeof createMarkerMatcher> | undefined {
  const proxies = config.proxies;
  const proxyGroups = config['proxy-groups'];
  const rules = config.rules;
  const proxyProviders = config['proxy-providers'];
  const ruleProviders = config['rule-providers'];

  if (options.requireDirectProxies) {
    if (!Array.isArray(proxies) || !proxies.every((item) => isRecord(item) && typeof item.name === 'string')) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    if (options.maxDirectProxies !== undefined && proxies.length > options.maxDirectProxies) {
      throw new SubconverterCoreError('clash_node_count_mismatch', '订阅转换失败');
    }
    if (!options.allowEmptyNodes && proxies.length === 0) {
      throw new SubconverterCoreError('clash_node_count_mismatch', '订阅转换失败');
    }
  } else {
    if (proxies !== undefined && proxies !== null && !Array.isArray(proxies)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    if (options.maxDirectProxies !== undefined && Array.isArray(proxies) && proxies.length > options.maxDirectProxies) {
      throw new SubconverterCoreError('clash_node_count_mismatch', '订阅转换失败');
    }
  }
  if (proxyGroups !== undefined && proxyGroups !== null && !Array.isArray(proxyGroups)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  if (rules !== undefined && rules !== null && !Array.isArray(rules)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  if (proxyProviders !== undefined && proxyProviders !== null && !isRecord(proxyProviders)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  if (ruleProviders !== undefined && ruleProviders !== null && !isRecord(ruleProviders)) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }

  const hasProxySource = (Array.isArray(proxies) && proxies.length > 0)
    || (isRecord(proxyProviders) && Object.keys(proxyProviders).length > 0);
  const hasRoutingSurface = (Array.isArray(proxyGroups) && proxyGroups.length > 0)
    || Array.isArray(rules)
    || (isRecord(ruleProviders) && Object.keys(ruleProviders).length > 0);

  if (!options.allowEmptyNodes && !hasProxySource) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }
  if (options.requireRoutingSurface && !hasRoutingSurface) {
    throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
  }

  const groups: unknown[] = Array.isArray(proxyGroups) ? proxyGroups : [];
  const nodes: unknown[] = Array.isArray(proxies) ? proxies : [];
  const names = new Set<string>();
  const matcher = options.markers ? createMarkerMatcher(options.markers) : undefined;

  for (const entry of nodes) {
    if (!isRecord(entry) || !isNonEmptyString(entry.name) || !isNonEmptyString(entry.type)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    // Prefer the source-specific duplicate marker error over a duplicate name.
    matcher?.registerProxy(entry);
    if (names.has(entry.name)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    validateExplicitNodeServer(entry);
    names.add(entry.name);
  }

  for (const entry of groups) {
    if (!isRecord(entry) || !isNonEmptyString(entry.name) || !isNonEmptyString(entry.type) || names.has(entry.name)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    validateExplicitNodeServer(entry);
    names.add(entry.name);
    matcher?.reserveName(entry.name);
  }

  for (const [, provider] of inlineProviders(proxyProviders)) {
    for (const node of provider.payload) {
      if (!isRecord(node)) continue;
      validateExplicitNodeServer(node);
      matcher?.registerProxy(node);
    }
  }

  for (const group of groups) {
    if (!isRecord(group)) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    if (
      group.proxies !== undefined
      && (
        !Array.isArray(group.proxies)
        || group.proxies.some((name) => typeof name !== 'string' || (!names.has(name) && !CLASH_BUILTINS.has(name)))
      )
    ) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
    if (
      group.use !== undefined
      && (
        !Array.isArray(group.use)
        || group.use.some((name) => typeof name !== 'string' || !isRecord(proxyProviders) || !Object.hasOwn(proxyProviders, name))
      )
    ) {
      throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
    }
  }
  return matcher;
}

function validatePartialClashReferences(config: Record<string, unknown>): void {
  const groups = (Array.isArray(config['proxy-groups']) ? config['proxy-groups'] : []).filter(isRecord);
  const nodes = [
    ...(Array.isArray(config.proxies) ? config.proxies : []),
    ...inlineProviders(config['proxy-providers']).flatMap(([, provider]) => provider.payload)
  ].filter(isRecord);
  const names = new Set([
    ...CLASH_BUILTINS,
    ...nodes.map((node) => node.name),
    ...groups.map((group) => group.name)
  ]);

  const badDialer = nodes.some((node) => node['dialer-proxy'] != null && !names.has(node['dialer-proxy']));
  const emptyGroup = groups.some((group) => !(
    (Array.isArray(group.proxies) && group.proxies.length > 0)
    || (Array.isArray(group.use) && group.use.length > 0)
    || group['include-all'] === true
    || group['include-all-proxies'] === true
    || group['include-all-providers'] === true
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
  converted: ParsedSourceConnection,
  restoreInsecure: boolean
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

  // 2. Never weaken the converter's certificate checks without explicit opt-in.
  if ((original.skipVerify === false || (original.skipVerify === true && restoreInsecure))
      && proxy['skip-cert-verify'] !== original.skipVerify) {
    changes['skip-cert-verify'] = original.skipVerify;
  }

  // 3. IP version preference.
  if (original.ipVersion !== undefined && proxy['ip-version'] !== original.ipVersion) {
    changes['ip-version'] = original.ipVersion;
  }

  // 4. Only a valid ports list in the converted node enables Hysteria2 hopping.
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

  // 5. ECH options: merge with existing converter ech-opts, removing mutually exclusive key.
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

function replaceClashSection(document: Document, key: string, value: unknown): void {
  const original = document.get(key, true);
  if (isSeq(original) || isMap(original)) {
    preserveClashAliases(document, original);
  }
  document.set(key, document.createNode(value, { aliasDuplicateObjects: false }));
}

function deleteClashSection(document: Document, key: string): boolean {
  const original = document.get(key, true);
  if (original === undefined) return false;
  if (isSeq(original) || isMap(original)) {
    preserveClashAliases(document, original);
  }
  return document.delete(key);
}

function isYamlMergeKey(node: unknown): boolean {
  if (!isScalar(node)) return false;
  return node.value === '<<' || (typeof node.value === 'symbol' && node.value.description === '<<');
}

function hasTopLevelDnsOrMerge(document: Document): boolean {
  return isMap(document.contents) && document.contents.items.some((pair) =>
    isYamlMergeKey(pair.key) || (isScalar(pair.key) && pair.key.value === 'dns')
  );
}

function hasMergeInProxies(document: Document): boolean {
  const proxiesNode = document.get('proxies', true);
  if (!isSeq(proxiesNode)) return false;
  return proxiesNode.items.some(
    (item) => isMap(item) && item.items.some((pair) => isYamlMergeKey(pair.key))
  );
}

function readSectionValue(
  document: Document,
  key: string,
  fallback: unknown,
  maxAliasCount: number,
  hadRootMerge: boolean
): unknown {
  const node = document.get(key, true);
  if (isNode(node)) {
    return node.toJS(document, { maxAliasCount });
  }
  if (node !== undefined) {
    return node;
  }
  if (hadRootMerge) {
    const merged: unknown = document.toJS({ maxAliasCount });
    if (isRecord(merged) && Object.hasOwn(merged, key)) {
      return merged[key];
    }
  }
  return fallback;
}

/**
 * Strips top-level `dns`, including `dns` inherited through top-level YAML merge keys (`<<:`).
 */
function stripTopLevelDns(document: Document, maxAliasCount: number): boolean {
  let changed = deleteClashSection(document, 'dns');

  if (isMap(document.contents) && document.contents.items.some((pair) => isYamlMergeKey(pair.key))) {
    let mergedRoot: unknown;
    try {
      mergedRoot = document.toJS({ maxAliasCount });
    } catch {
      throw new SubconverterCoreError('clash_dns_strip_failed', '订阅转换失败');
    }
    if (isRecord(mergedRoot) && Object.hasOwn(mergedRoot, 'dns')) {
      for (const pair of document.contents.items) {
        if (isYamlMergeKey(pair.key) && pair.value && (isSeq(pair.value) || isMap(pair.value))) {
          preserveClashAliases(document, pair.value);
        }
      }
      document.contents.items = document.contents.items.filter((pair) => !isYamlMergeKey(pair.key));
      for (const [key, value] of Object.entries(mergedRoot)) {
        if (key === 'dns' || key === '<<') continue;
        if (!document.contents.has(key)) {
          document.set(key, document.createNode(value, { aliasDuplicateObjects: false }));
        }
      }
      changed = true;
    }
  }

  return changed;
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
    if (!members.length && !(Array.isArray(group.use) && group.use.length)
        && !group['include-all'] && !group['include-all-proxies'] && !group['include-all-providers']) {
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
  const renames = new Map<string, { originals: string[]; to: string; entry: ClashMarkerEntry }>();

  return {
    reserveName(name: string) {
      if (!markerPresent.test(name)) reserved.add(name);
    },

    // Index each occurrence, including aliases and nodes in inline providers.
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

    finalizeNames(orderedMarkers?: readonly string[]): void {
      renames.clear();
      const visitOrder = new Set<string>(orderedMarkers ?? []);
      for (const marker of matched.keys()) {
        visitOrder.add(marker);
      }
      for (const marker of visitOrder) {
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
        renames.set(marker, { originals, to: cleanName, entry });
      }
    },

    coverage(): ClashCoverage | null {
      // External providers can hide the converted nodes, but local skips are still known.
      const missing: ClashMissingSource[] = [];
      markers.skipped?.forEach(({ index, name, reason }) => missing.push({ index, name, reason }));
      if (!matched.size) return missing.length ? { total: null, missing } : null;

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

    removeMarkers(document: Document): boolean {
      if (matched.size === 0) return false;
      if (renames.size === 0) {
        this.finalizeNames();
      }

      visit(document, {
        Scalar(_key, scalar) {
          if (typeof scalar.value !== 'string' || !markerPresent.test(scalar.value)) return;
          let text = scalar.value;
          for (const match of scalar.value.matchAll(pattern)) {
            const rename = renames.get(match[0]);
            if (!rename) continue;
            for (const original of rename.originals) {
              if (text.includes(original)) {
                text = text.replaceAll(original, () => rename.to);
                break;
              }
            }
          }
          scalar.value = text;
        }
      });
      return true;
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
  const { document, config } = readClashDocument(converted, maxAliasCount);
  const matcher = validateClashConfig(config, {
    allowEmptyNodes,
    requireRoutingSurface,
    requireDirectProxies,
    maxDirectProxies,
    markers
  });

  let hasDirectRealNode = false;
  const proxies: unknown[] = Array.isArray(config.proxies) ? config.proxies : [];
  const indexedProxies: Array<{ order: number; marker?: string; proxy: unknown }> = [];

  for (const [position, proxy] of proxies.entries()) {
    if (!isRecord(proxy)) {
      indexedProxies.push({ order: Number.MAX_SAFE_INTEGER - proxies.length + position, proxy });
      continue;
    }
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
    const restored = restoreProxyFields(proxy, matched.connection, convertedNode, options.restoreInsecure === true);
    indexedProxies.push({ order: matched.lineIndex, marker: matched.marker, proxy: restored });
  }

  let orderedProxies = indexedProxies;
  let reordered = false;
  if (preserveSourceOrder && indexedProxies.length > 1) {
    const sorted = [...indexedProxies].sort((a, b) => a.order - b.order);
    reordered = sorted.some((item, index) => item !== indexedProxies[index]);
    if (reordered) {
      orderedProxies = sorted;
    }
  }
  const nextProxies: unknown[] = orderedProxies.map((item) => item.proxy);

  const providers = config['proxy-providers'];
  const hasRealNode = requireDirectProxies
    ? hasDirectRealNode
    : (hasDirectRealNode || hasClashProvider(providers));
  let nextProviders: Record<string, unknown> | undefined;

  if (isRecord(providers)) {
    for (const [providerName, provider] of inlineProviders(providers)) {
      const originalPayload = provider.payload;
      const updatedPayload = originalPayload.map((proxy: unknown) => {
        if (!isRecord(proxy)) return proxy;
        const convertedNode = extractConvertedProxyConnection(proxy);
        if (!convertedNode) {
          if (markers && !LOCAL_PROXY_TYPES.has(normalizeProtocolType(String(proxy.type ?? '')))) {
            throw new SubconverterCoreError('clash_structure_invalid', '订阅转换失败');
          }
          return proxy;
        }
        if (!matcher) return proxy;
        const matched = matcher.match(convertedNode, proxy);
        return restoreProxyFields(proxy, matched.connection, convertedNode, options.restoreInsecure === true);
      });
      if (updatedPayload.some((proxy, index) => proxy !== originalPayload[index])) {
        nextProviders ??= { ...providers };
        nextProviders[providerName] = { ...provider, payload: updatedPayload };
      }
    }
  }

  if (!hasRealNode && !allowEmptyNodes) {
    throw new SubconverterCoreError('clash_no_real_nodes', '订阅转换失败：该客户端暂无兼容节点');
  }

  const coverage = matcher?.coverage() ?? null;
  if (coverage?.total != null && coverage.missing.length > 0) {
    validatePartialClashReferences(config);
  }

  // Assign deduplicated display names in final output order (source order when preserveSourceOrder is true).
  matcher?.finalizeNames(
    orderedProxies
      .map((item) => item.marker)
      .filter((marker): marker is string => marker !== undefined)
  );

  const hadRootMerge = isMap(document.contents) && document.contents.items.some((pair) => isYamlMergeKey(pair.key));
  const proxiesChanged = reordered
    || (requireDirectProxies && (hadRootMerge || hasMergeInProxies(document)))
    || nextProxies.some((proxy, index) => proxy !== proxies[index]);
  if (proxiesChanged) {
    replaceClashSection(document, 'proxies', nextProxies);
  }
  if (nextProviders) {
    replaceClashSection(document, 'proxy-providers', nextProviders);
  }

  const dnsRemoved = stripDns ? stripTopLevelDns(document, maxAliasCount) : false;
  const groups = config['proxy-groups'];
  const cleaned = Array.isArray(groups) ? removeDirectChoices(groups, nextProxies) : groups;
  const selectorsChanged = cleaned !== groups;
  if (selectorsChanged) replaceClashSection(document, 'proxy-groups', cleaned);
  const markersRemoved = matcher?.removeMarkers(document) ?? false;

  let sectionsTransformed = false;
  if (options.transformSections) {
    const rawFinalProxies = readSectionValue(document, 'proxies', [], maxAliasCount, hadRootMerge);
    const rawFinalGroups = readSectionValue(document, 'proxy-groups', [], maxAliasCount, hadRootMerge);
    const finalProxies = Array.isArray(rawFinalProxies) ? rawFinalProxies.filter(isRecord) : [];
    const finalGroups = Array.isArray(rawFinalGroups) ? rawFinalGroups : [];
    const updatedSections = options.transformSections({
      proxies: finalProxies,
      proxyGroups: finalGroups
    });
    if (updatedSections) {
      if (updatedSections.proxies !== undefined) {
        replaceClashSection(document, 'proxies', updatedSections.proxies);
        sectionsTransformed = true;
      }
      if (updatedSections.proxyGroups !== undefined) {
        const updatedGroups = removeDirectChoices(updatedSections.proxyGroups, updatedSections.proxies ?? finalProxies);
        replaceClashSection(document, 'proxy-groups', updatedGroups);
        sectionsTransformed = true;
      }
    }
  }

  const modified = proxiesChanged
    || Boolean(nextProviders)
    || dnsRemoved
    || selectorsChanged
    || markersRemoved
    || sectionsTransformed;
  const result = modified ? document.toString() : converted;

  if (markers && createClashMarkerPresencePattern(markers.prefix).test(result)) {
    throw new SubconverterCoreError('clash_node_marker_in_output', '订阅转换失败');
  }

  if (stripDns && (dnsRemoved || hadRootMerge || Object.hasOwn(config, 'dns'))) {
    if (hadRootMerge || !isMap(document.contents)) {
      const { config: verifiedConfig } = readClashDocument(result, maxAliasCount);
      if (Object.hasOwn(verifiedConfig, 'dns')) {
        throw new SubconverterCoreError('clash_dns_strip_failed', '订阅转换失败');
      }
    } else if (hasTopLevelDnsOrMerge(document)) {
      throw new SubconverterCoreError('clash_dns_strip_failed', '订阅转换失败');
    }
  }

  return { body: result, coverage };
}
