import { isRecord, sanitizeSingleLineText } from './encoding.js';
import { SubconverterCoreError } from './errors.js';
import { UDP_DEFAULT_PROTOCOLS, normalizeProtocolType, parseBooleanSetting } from './source.js';

export type ClashRoutingSafety = 'off' | 'audit' | 'strict';

export interface ClashRoutingOptions {
  /** Optional policy for the maintained ACL4SSR_Online template. Edits only in strict mode. */
  routingPreset?: 'acl4ssr-online';
  /** Additional exact proxy/group names whose traffic must not fall through to direct. */
  protectedGroups?: readonly string[];
}

export interface ClashRoutingIssue {
  code: 'direct_mode' | 'global_selection' | 'unknown_mode' | 'missing_rules' | 'missing_final'
    | 'unsupported_rule' | 'direct_path' | 'empty_group' | 'group_cycle' | 'group_depth'
    | 'empty_fallback' | 'unresolved_target' | 'duplicate_name' | 'dynamic_provider'
    | 'udp_fallthrough' | 'template_mismatch' | 'insecure_tls';
  severity: 'error' | 'warning';
  /** Name only, never the full rule or node. */
  target?: string;
  /** First observed chain of choices for a nested exit. */
  path?: string[];
  /** One-based position in the evaluated rules. */
  ruleNumber?: number;
}

type Section = Record<string, unknown>;
type Report = (
  code: ClashRoutingIssue['code'], target?: string, ruleNumber?: number,
  severity?: ClashRoutingIssue['severity'], path?: string[]
) => void;

const onlineGroups = new Set(['🚀 节点选择', '♻️ 自动选择', '🌍 国外媒体', '📲 电报信息', '🐟 漏网之鱼']);
const onlineDirect = new Set(['DIRECT', 'COMPATIBLE', '🎯 全球直连']);
const rejected = new Set(['REJECT', 'REJECT-DROP']);
const bypass = new Set(['DIRECT', 'COMPATIBLE', 'PASS']);
const supportedGroups = new Set(['select', 'url-test', 'fallback', 'load-balance']);
// Be conservative for unknown transports. A successful YAML load alone says
// nothing about the outbound's SupportUDP() result.
const nativeUdp = new Set(['tuic', 'hysteria', 'hysteria2', 'shadowquic', 'sudoku', 'reject', 'reject-drop']);

function dynamic(group: Section) {
  return group['include-all'] === true || group['include-all-proxies'] === true
    || group['include-all-providers'] === true || (Array.isArray(group.use) && group.use.length > 0);
}

function mayFilterToEmpty(group: Section) {
  return dynamic(group) || Boolean(group['exclude-filter'] || group['exclude-type']);
}

// Only detach the direct choices from these groups. The domestic group itself,
// its rules, and the Apple, Microsoft and Google FCM selectors stay intact.
function protectOnlineGroups(groups: Section[]): Section[] {
  return groups.map(group => {
    if (!onlineGroups.has(String(group.name))) return group;
    let next = group;
    if (Array.isArray(group.proxies) && group.proxies.some(name => onlineDirect.has(name))) {
      const members = group.proxies.filter(name => !onlineDirect.has(name));
      next = { ...group, proxies: members };
      if (onlineDirect.has(String(group['default-selected']))) {
        if (members.length) next['default-selected'] = members[0];
        else delete next['default-selected'];
      }
    }
    if (mayFilterToEmpty(group) && onlineDirect.has(String(group['empty-fallback'] || 'COMPATIBLE'))) {
      next = { ...next, 'empty-fallback': 'REJECT' };
    }
    return next;
  });
}

function named(entries: Section[], report: Report) {
  const map = new Map<string, Section>();
  for (const entry of entries) {
    const name = entry.name;
    if (typeof name !== 'string' || !name) {
      report('unresolved_target');
      continue;
    }
    if (map.has(name) || bypass.has(name) || rejected.has(name)) report('duplicate_name', name);
    map.set(name, entry);
  }
  return map;
}

/** Validate every selectable exit, independent of the default or previously saved choice.
 * The return value means at least one choice may make Mihomo continue matching UDP rules.
 */
function buildWalker(nodes: Map<string, Section>, groups: Map<string, Section>, providers: Section, report: Report) {
  const memo = new Map<string, boolean>();
  const visiting = new Set<string>();
  function checkProxy(proxy: Section, context: string): boolean {
    const type = normalizeProtocolType(String(proxy.type ?? ''));
    if (['direct', 'compatible', 'pass', 'rematch', 'dns'].includes(type)) {
      report('direct_path', context, undefined, 'error', [...visiting, String(proxy.name ?? context)]);
    }
    if (!type) report('unresolved_target', context);
    const udp = parseBooleanSetting(proxy.udp);
    if (udp === false) return true;
    if (UDP_DEFAULT_PROTOCOLS.has(type) || type === 'socks5') return udp !== true;
    return !nativeUdp.has(type);
  }
  function walk(name: string): boolean {
    if (rejected.has(name)) return false;
    if (bypass.has(name)) {
      report('direct_path', name);
      return true;
    }
    const known = memo.get(name);
    if (known !== undefined) return known;
    if (visiting.has(name) || visiting.size >= 64) {
      report(visiting.has(name) ? 'group_cycle' : 'group_depth', name);
      return true;
    }
    const group = groups.get(name);
    if (!group) {
      const node = nodes.get(name);
      if (!node) {
        report('unresolved_target', name);
        return true;
      }
      const maySkip = checkProxy(node, name);
      memo.set(name, maySkip);
      return maySkip;
    }
    visiting.add(name);
    let maySkip = parseBooleanSetting(group['disable-udp']) === true;
    const members = Array.isArray(group.proxies) ? group.proxies : [];
    if (!supportedGroups.has(String(group.type))) report('unresolved_target', name);
    if (!members.length && !dynamic(group)) report('empty_group', name);
    for (const child of members) {
      if (typeof child !== 'string') report('unresolved_target', name);
      else if (bypass.has(child)) report('direct_path', name, undefined, 'error', [...visiting, child]);
      else if (walk(child)) maySkip = true;
    }
    if (mayFilterToEmpty(group)) {
      const fallback = String(group['empty-fallback'] || 'COMPATIBLE');
      if (bypass.has(fallback)) report('empty_fallback', name);
      else if (groups.has(fallback)) report('unresolved_target', name);
      else if (walk(fallback)) maySkip = true;
      // Do not try to execute arbitrary template regexes or fetch remote providers.
      if (group['include-all'] === true || group['include-all-proxies'] === true) {
        for (const node of nodes.values()) if (checkProxy(node, name)) maySkip = true;
      }
      const used = group['include-all'] === true || group['include-all-providers'] === true
        ? Object.keys(providers) : Array.isArray(group.use) ? group.use : [];
      for (const key of used) {
        const provider = Object.hasOwn(providers, key) ? providers[key] : undefined;
        if (!isRecord(provider)) report('unresolved_target', name);
        else if (provider.type === 'inline' && Array.isArray(provider.payload)) {
          if (isRecord(provider.override) && parseBooleanSetting(provider.override.udp) === false) maySkip = true;
          for (const proxy of provider.payload) {
            if (!isRecord(proxy)) report('unresolved_target', name);
            else if (checkProxy(proxy, name)) maySkip = true;
          }
        } else {
          report('dynamic_provider', name, undefined, 'warning');
          maySkip = true;
        }
      }
    }
    visiting.delete(name);
    memo.set(name, maySkip);
    return maySkip;
  }
  return walk;
}

// Mihomo ParseRulePayload uses the last field only for logical and regexp
// predicates. Common rules use field 3, followed by zero or more modifiers.
const commaPayload = new Set(['AND', 'OR', 'NOT', 'DOMAIN-REGEX', 'PROCESS-NAME-REGEX', 'PROCESS-PATH-REGEX']);

function parseRule(value: unknown) {
  if (typeof value !== 'string') return undefined;
  const parts = value.split(',').map(item => item.trim());
  const kind = parts[0]?.toUpperCase();
  if (!kind || kind === 'SUB-RULE') return undefined;
  const final = kind === 'MATCH';
  if (final ? parts.length !== 2 : parts.length < 3) return undefined;
  const end = final ? 1 : commaPayload.has(kind) ? parts.length - 1 : 2;
  const target = parts[end];
  if (!target) return undefined;
  const network = kind === 'NETWORK' ? parts[1]?.toLowerCase() : undefined;
  const catchAll = final || network === 'udp' || network === 'tcp'
    || ((kind === 'IP-CIDR' || kind === 'IP-CIDR6') && (parts[1] === '0.0.0.0/0' || parts[1] === '::/0'));
  parts[end] = 'REJECT';
  return { target, final, network, catchAll, deny: parts.join(',') };
}

interface RoutingResult {
  issues: ClashRoutingIssue[];
  groups?: Section[];
  rules?: string[];
}

/** Only strict + an explicit preset may modify group membership and add scoped guards. */
function inspect(config: Section, opts: ClashRoutingOptions, repair: boolean): RoutingResult {
  const issues: ClashRoutingIssue[] = [];
  const seen = new Set<string>();
  const report: Report = (code, name, ruleNumber, severity = 'error', path) => {
    const key = JSON.stringify([code, name]);
    if (seen.has(key)) return;
    seen.add(key);
    const target = name && sanitizeSingleLineText(name, 100);
    issues.push({
      code, severity,
      ...(target ? { target } : {}),
      ...(path ? { path: path.map(item => sanitizeSingleLineText(item, 100)) } : {}),
      ...(ruleNumber ? { ruleNumber } : {})
    });
  };
  const result: RoutingResult = { issues };
  const mode = String(config.mode ?? 'rule').toLowerCase();
  const online = opts.routingPreset === 'acl4ssr-online';
  const nodes = named(Array.isArray(config.proxies) ? config.proxies.filter(isRecord) : [], report);
  const original = Array.isArray(config['proxy-groups']) ? config['proxy-groups'].filter(isRecord) : [];
  if ((Array.isArray(config.proxies) && !config.proxies.every(isRecord))
      || (Array.isArray(config['proxy-groups']) && original.length !== config['proxy-groups'].length)) {
    report('unresolved_target');
  }
  const updated = repair && online ? protectOnlineGroups(original) : original;
  if (updated.some((group, i) => group !== original[i])) result.groups = updated;
  const groups = named(updated, report);
  for (const [name, node] of nodes) {
    if (groups.has(name)) report('duplicate_name', name);
    if (parseBooleanSetting(node['skip-cert-verify'])) report('insecure_tls', name, undefined, 'warning');
  }
  const providers = config['proxy-providers'];
  const walk = buildWalker(nodes, groups, isRecord(providers) ? providers : {}, report);
  const protectedNames = new Set(opts.protectedGroups);
  if (online) {
    if (mode !== 'rule') report('template_mismatch');
    for (const name of onlineGroups) {
      if (!groups.has(name)) report('template_mismatch', name);
      protectedNames.add(name);
    }
  }
  if (mode === 'direct') report('direct_mode');
  else if (mode === 'global') {
    report('global_selection', undefined, undefined, 'warning');
    if (groups.has('GLOBAL')) protectedNames.add('GLOBAL');
  } else if (mode !== 'rule') report('unknown_mode');
  if (mode !== 'rule') {
    for (const name of protectedNames) walk(name);
    return result;
  }

  const raw: unknown[] = Array.isArray(config.rules) ? config.rules : [];
  const rules = raw.map(parseRule);
  if (!rules.length) report('missing_rules');
  else if (!rules.some(rule => rule?.final)) report('missing_final');
  if (online) {
    const firstMatch = rules.findIndex(rule => rule?.final);
    const routed = new Set(rules.slice(0, firstMatch + 1).map(rule => rule?.target));
    for (const name of onlineGroups) {
      if (name !== '♻️ 自动选择' && !routed.has(name)) report('template_mismatch', name);
    }
    if (rules[firstMatch]?.target !== '🐟 漏网之鱼') report('template_mismatch', '🐟 漏网之鱼');
  }
  for (const rule of rules) {
    if (rule?.catchAll) protectedNames.add(rule.target);
  }
  for (const name of protectedNames) walk(name);

  // Scan backwards once. A later domestic DIRECT can win *before* a final
  // REJECT, so protect the same predicate immediately after the affected rule.
  let safeSuffix = false;
  const guards = new Map<number, string>();
  for (let i = rules.length - 1; i >= 0; i--) {
    const rule = rules[i];
    if (!rule) {
      report('unsupported_rule', undefined, i + 1);
      safeSuffix = false;
      continue;
    }
    const { target, network, final, deny } = rule;
    if (!groups.has(target) && !nodes.has(target) && !bypass.has(target) && !rejected.has(target)) {
      report('unresolved_target', target, i + 1);
    }
    if (network === 'tcp') continue;
    const protectedRoute = protectedNames.has(target) || (nodes.has(target) && nodes.get(target)?.type !== 'direct');
    const next = rules[i + 1];
    const alreadyGuarded = next && rejected.has(next.target) && next.deny === deny;
    if (protectedRoute && walk(target) && !safeSuffix && !alreadyGuarded) {
      if (repair && online && onlineGroups.has(target)) guards.set(i, deny);
      else report('udp_fallthrough', target, i + 1);
    }
    if (final || network === 'udp') safeSuffix = protectedRoute || rejected.has(target);
    else if (!protectedRoute && !rejected.has(target)) safeSuffix = false;
  }
  if (guards.size) {
    result.rules = raw.flatMap((line, i) => guards.has(i) ? [String(line), guards.get(i)!] : [String(line)]);
  }
  return result;
}

export function auditClashRouting(config: Section, options: ClashRoutingOptions = {}): ClashRoutingIssue[] {
  return inspect(config, options, false).issues;
}

export function checkClashRouting(config: Section, options: ClashRoutingOptions, strict: boolean): RoutingResult {
  const result = inspect(config, options, strict);
  if (strict && result.issues.some(issue => issue.severity === 'error')) {
    throw new SubconverterCoreError('clash_routing_unsafe', 'Clash 配置未通过路由安全检查', { routingIssues: result.issues });
  }
  return result;
}
