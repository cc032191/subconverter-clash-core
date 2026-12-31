import { describe, expect, it } from 'vitest';
import { parse, stringify } from 'yaml';
import { processClashProfile, type ProcessClashProfileOptions } from './index.js';

const node = { name: 'A', type: 'ss', server: 'a.invalid', port: 443, cipher: 'aes-128-gcm', password: 'secret', udp: true };
const select = (name: string, proxies: string[], attrs: object = {}) =>
  ({ name, type: 'select', proxies, ...attrs });
const base = {
  mode: 'rule', proxies: [node],
  'proxy-groups': [select('Proxy', ['A'])],
  rules: ['DOMAIN-SUFFIX,cn,DIRECT', 'MATCH,Proxy']
};
function check(changes: object = {}, options: Partial<ProcessClashProfileOptions> = {}) {
  return processClashProfile(stringify({ ...base, ...changes }), {
    sourceText: '', routingSafety: 'strict', ...options
  });
}

describe('final routing safety', () => {
  it.each([
    ['direct', { mode: 'direct' }, 'direct_mode'],
    ['empty rules', { rules: [] }, 'missing_rules'],
    ['no catch-all', { rules: ['GEOIP,CN,DIRECT'] }, 'missing_final'],
    ['direct final', { rules: ['MATCH,DIRECT'] }, 'direct_path'],
    ['catch-all IPv4 bypass', { rules: ['IP-CIDR,0.0.0.0/0,DIRECT,no-resolve', 'MATCH,Proxy'] }, 'direct_path'],
    ['catch-all IPv6 bypass', { rules: ['IP-CIDR6,::/0,DIRECT', 'MATCH,Proxy'] }, 'direct_path'],
    ['global UDP bypass', { rules: ['NETWORK,UDP,DIRECT', 'MATCH,Proxy'] }, 'direct_path'],
    ['unresolved', { rules: ['MATCH,missing'] }, 'unresolved_target'],
    ['fallthrough', { rules: ['MATCH,PASS'] }, 'direct_path'],
    ['compatible', { rules: ['MATCH,COMPATIBLE'] }, 'direct_path'],
    ['direct-only selector', { 'proxy-groups': [select('Proxy', ['DIRECT'])] }, 'direct_path'],
    ['named direct', { proxies: [node, { name: 'exit', type: 'direct' }], 'proxy-groups': [select('Proxy', ['exit'])] }, 'direct_path'],
    ['cycle', { 'proxy-groups': [select('Proxy', ['B']), select('B', ['Proxy'])] }, 'group_cycle'],
    ['disabled on group', { 'proxy-groups': [select('Proxy', ['A'], { 'disable-udp': true })] }, 'udp_fallthrough'],
    ['disabled on node', { proxies: [{ ...node, udp: false }] }, 'udp_fallthrough'],
    ['unverified UDP capability', { proxies: [{ ...node, type: 'unknown-protocol', udp: undefined }] }, 'udp_fallthrough'],
    ['omitted on SS', { proxies: [{ ...node, udp: undefined }] }, 'udp_fallthrough'],
    ['HTTP-only node', { proxies: [{ ...node, type: 'http' }] }, 'udp_fallthrough'],
    ['exclusion on explicit list', { 'proxy-groups': [select('Proxy', ['A'], { 'exclude-filter': '.*' })] }, 'empty_fallback'],
    ['exclude type on explicit list', { 'proxy-groups': [select('Proxy', ['A'], { 'exclude-type': 'ss' })] }, 'empty_fallback'],
    ['provider disables UDP', {
      'proxy-providers': { Inline: { type: 'inline', payload: [node], override: { udp: false } } },
      'proxy-groups': [select('Proxy', [], { use: ['Inline'], 'empty-fallback': 'REJECT' })]
    }, 'udp_fallthrough'],
    ['empty group', { 'proxy-groups': [select('Proxy', [])] }, 'empty_group'],
    ['dynamic default', { 'proxy-groups': [select('Proxy', [], { 'include-all-proxies': true, filter: '^missing$' })] }, 'empty_fallback']
  ])('reports %s without changing the body and blocks in strict mode', (_label, config, code) => {
    const off = check(config, { routingSafety: 'off' });
    expect(off).not.toHaveProperty('routingIssues');
    const audit = check(config, { routingSafety: 'audit' });
    expect(audit.body).toBe(off.body);
    expect(audit.routingIssues).toContainEqual(expect.objectContaining({ code, severity: 'error' }));
    expect(JSON.stringify(audit.routingIssues)).not.toContain('secret');
    expect(() => check(config)).toThrowError(expect.objectContaining({
      code: 'clash_routing_unsafe',
      details: expect.objectContaining({ routingIssues: audit.routingIssues })
    }));
  });

  it.each(['select', 'url-test', 'fallback', 'load-balance'])('checks nested %s after transformSections', type => {
    const cfg = { 'proxy-groups': [select('Proxy', ['Auto']), select('Auto', ['A'], { type })] };
    expect(check(cfg).routingIssues).toEqual([]);
    expect(() => check(cfg, { transformSections: () => ({
      proxyGroups: [select('Proxy', ['Auto']), select('Auto', ['A', 'DIRECT'], { type })]
    }) })).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
  });

  it('reports a bad conditional route even if the final group is safe', () => {
    const cfg = { 'proxy-groups': [...base['proxy-groups'], select('Media', ['DIRECT', 'A'])],
      rules: ['DOMAIN,video.invalid,Media', 'GEOIP,CN,DIRECT', 'MATCH,Proxy'] };
    expect(() => check(cfg, { protectedGroups: ['Media'] })).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
  });

  it('checks malformed mode options and does not let a notice exemption bypass normal profiles', () => {
    expect(() => check({}, { routingSafety: 'typo' as 'off' })).toThrowError();
    expect(() => check({ mode: 'direct', proxies: [{ name: 'A', type: 'direct' }] },
      { allowEmptyNodes: true })).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
    expect(() => check({}, { transformSections: () => ({ proxyGroups: [null, ...base['proxy-groups']] }) }))
      .toThrowError();
  });

  it('handles missing routing surfaces in audit/strict, even if the converter did not emit groups', () => {
    const missing = { 'proxy-groups': undefined, rules: undefined };
    expect(check(missing, { routingSafety: 'audit', requireRoutingSurface: false }).routingIssues)
      .toContainEqual(expect.objectContaining({ code: 'missing_rules' }));
    expect(() => check(missing)).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
    expect(() => check(missing, { routingSafety: 'off' })).toThrowError(expect.objectContaining({ code: 'clash_structure_invalid' }));
  });

  it('reports a reachable inline provider direct exit and ignores unrelated direct groups', () => {
    const config = {
      'proxy-groups': [select('Proxy', [], { use: ['Pool'], 'empty-fallback': 'REJECT' }), select('Home', ['DIRECT'])],
      'proxy-providers': { Pool: { type: 'inline', payload: [{ name: 'Fake', type: 'direct' }] } }
    };
    expect(() => check(config)).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
  });

  it('detects the actual target before rule options and handles logical predicates containing commas', () => {
    const rules = ['AND,((DOMAIN,one.invalid),(NETWORK,tcp)),Proxy',
      'IP-CIDR,10.0.0.0/8,Proxy,src,no-resolve', 'MATCH,Proxy'];
    expect(check({ rules }).routingIssues).toEqual([]);
    expect(() => check({ rules: ['NETWORK,UDP,DIRECT,Proxy', 'MATCH,Proxy'] })).toThrowError();
  });

  it('only protects intended paths and honors scoped UDP rejection before a later DIRECT', () => {
    const groups = [select('Domestic', ['DIRECT', 'Proxy']), ...base['proxy-groups']];
    const cfg = { proxies: [{ ...node, udp: false }], 'proxy-groups': groups,
      rules: ['IP-CIDR,1.2.3.0/24,Proxy,no-resolve', 'GEOIP,CN,Domestic', 'MATCH,Proxy', 'MATCH,REJECT'] };
    expect(() => check(cfg)).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
    cfg.rules.splice(1, 0, 'IP-CIDR,1.2.3.0/24,REJECT,no-resolve');
    expect(check(cfg).routingIssues).toEqual([]);
    expect(parse(check(cfg).body)['proxy-groups']).toEqual(groups);
    expect(check({ proxies: cfg.proxies, rules: ['MATCH,Proxy', 'NETWORK,UDP,REJECT'] }).routingIssues).toEqual([]);
  });

  it('ignores lists unless enabled, distinguishes notices and flags runtime dependencies', () => {
    const list = { proxies: [node] };
    expect(processClashProfile(stringify(list), { sourceText: '', requireRoutingSurface: false })).not.toHaveProperty('routingIssues');
    expect(() => check({ rules: [] }, { requireRoutingSurface: false })).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
    expect(check({ proxies: [], 'proxy-groups': [], rules: [] }, { allowEmptyNodes: true }).routingIssues).toEqual([]);
    expect(check({ mode: 'global', rules: [] }).routingIssues).toContainEqual(expect.objectContaining({ code: 'global_selection', severity: 'warning' }));
    const external = { 'proxy-providers': { Pool: { type: 'http', url: 'https://example.invalid/pool' } },
      'proxy-groups': [select('Proxy', [], { use: ['Pool'], 'empty-fallback': 'REJECT' })],
      rules: ['MATCH,Proxy', 'MATCH,REJECT'] };
    expect(check(external).routingIssues).toContainEqual(expect.objectContaining({ code: 'dynamic_provider', severity: 'warning' }));
  });
});

describe('opt-in ACL4SSR Online protection', () => {
  const groups = [
    select('🚀 节点选择', ['♻️ 自动选择', 'DIRECT', 'A']),
    select('♻️ 自动选择', ['A'], { type: 'url-test' }),
    select('🎯 全球直连', ['DIRECT', '🚀 节点选择']),
    select('🌍 国外媒体', ['🚀 节点选择', '🎯 全球直连', 'A'], { 'default-selected': '🎯 全球直连' }),
    select('📲 电报信息', ['🚀 节点选择', '🎯 全球直连']),
    select('🐟 漏网之鱼', ['🚀 节点选择', '🎯 全球直连', '♻️ 自动选择']),
    ...['Ⓜ️ 微软服务', '🍎 苹果服务', '📢 谷歌FCM', '🍃 应用净化'].map(name => select(name, ['🎯 全球直连', '🚀 节点选择']))
  ];
  const rules = ['DOMAIN,foo.invalid,🌍 国外媒体', 'IP-CIDR,1.2.3.0/24,📲 电报信息,no-resolve',
    'DOMAIN,bar.invalid,🚀 节点选择', 'GEOIP,CN,🎯 全球直连', 'MATCH,🐟 漏网之鱼'];
  const cfg = { 'proxy-groups': groups, rules };
  const preset = { routingPreset: 'acl4ssr-online' } as const;
  it('audits first and preserves unrelated groups, service choices and valid UDP paths', () => {
    const audited = check(cfg, { ...preset, routingSafety: 'audit' });
    expect(audited.body).toBe(check(cfg, { routingSafety: 'off' }).body);
    expect(audited.routingIssues?.some(issue => issue.code === 'direct_path')).toBe(true);
    expect(audited.routingIssues).toContainEqual(expect.objectContaining({
      code: 'direct_path', path: ['🌍 国外媒体', '🎯 全球直连', 'DIRECT']
    }));
    const strict = parse(check(cfg, preset).body);
    expect(strict.rules).toEqual(rules);
    expect(strict['proxy-groups'][2]).toEqual(groups[2]);
    expect(strict['proxy-groups'].slice(6)).toEqual(groups.slice(6));
    for (const i of [0, 1, 3, 4, 5]) {
      expect(strict['proxy-groups'][i].proxies).not.toContain('🎯 全球直连');
      expect(strict['proxy-groups'][i].proxies).not.toContain('DIRECT');
    }
    expect(strict['proxy-groups'][3]['default-selected']).toBe('🚀 节点选择');
  });
  it('does not change existing domestic or service selectors when a caller adds notices', () => {
    const result = check(cfg, {
      ...preset,
      transformSections: ({ proxies, proxyGroups }) => ({
        proxies: [...proxies, { ...node, name: 'Note', server: 'notice.invalid', udp: undefined }],
        proxyGroups: proxyGroups.map(group => (group as { name: string }).name === '🚀 节点选择'
          ? select('🚀 节点选择', ['A', 'Note', 'DIRECT']) : group)
      })
    });
    const final = parse(result.body);
    expect(final['proxy-groups'][0].proxies).toEqual(['A', 'Note']);
    expect(final['proxy-groups'][2]).toEqual(groups[2]);
    expect(final['proxy-groups'].slice(6)).toEqual(groups.slice(6));
    expect(final.rules.at(-1)).toBe('MATCH,REJECT');
  });
  it('blocks only UDP fallthrough for matching protected rules and is idempotent', () => {
    const fixed = parse(check({ ...cfg, proxies: [{ ...node, udp: false }] }, preset).body);
    expect(fixed.rules).toEqual([
      rules[0], 'DOMAIN,foo.invalid,REJECT', rules[1], 'IP-CIDR,1.2.3.0/24,REJECT,no-resolve',
      rules[2], 'DOMAIN,bar.invalid,REJECT', rules[3], rules[4], 'MATCH,REJECT'
    ]);
    expect(fixed.proxies[0].udp).toBe(false);
    expect(parse(check(fixed, preset).body)).toEqual(fixed);
  });
  it('does not guess policies when the named template is incomplete', () => {
    expect(() => check({ ...cfg, rules: rules.slice(-2) }, preset)).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
    expect(() => check({ ...cfg, rules: [rules.at(-1), ...rules] }, preset)).toThrowError(expect.objectContaining({ code: 'clash_routing_unsafe' }));
  });
  it('forces the protected dynamic group to reject on an empty result and preserves the template in audit', () => {
    const dynamic = { ...cfg, 'proxy-groups': groups.map(g => g.name === '♻️ 自动选择'
      ? { ...g, 'exclude-filter': '.*', 'empty-fallback': 'COMPATIBLE' } : g) };
    expect(check(dynamic, { ...preset, routingSafety: 'audit' }).routingIssues).toContainEqual(
      expect.objectContaining({ code: 'empty_fallback' }));
    const protectedProfile = parse(check(dynamic, preset).body);
    expect(protectedProfile['proxy-groups'][1]['empty-fallback']).toBe('REJECT');
  });
});
