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
    sourceText: '', ...options
  });
}

describe('Clash selector cleanup', () => {
  it('retains structural validation and permits intentional proxy lists', () => {
    const list = { mode: undefined, 'proxy-groups': undefined, rules: undefined };
    expect(() => check(list)).toThrowError(expect.objectContaining({ code: 'clash_structure_invalid' }));
    expect(parse(check(list, { requireRoutingSurface: false }).body)).toEqual({ proxies: [node] });
  });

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
  const cfg = { dns: { enable: true }, 'proxy-groups': groups, rules };
  const safeGroups = [
    select('🚀 节点选择', ['♻️ 自动选择', 'A']),
    groups[1]!, groups[2]!,
    select('🌍 国外媒体', ['🚀 节点选择', 'A'], { 'default-selected': '🚀 节点选择' }),
    select('📲 电报信息', ['🚀 节点选择']),
    select('🐟 漏网之鱼', ['🚀 节点选择', '♻️ 自动选择']),
    ...groups.slice(6)
  ];
  const safe = { 'proxy-groups': safeGroups, rules };

  it('cleans only the four requested selectors and returns just the profile and coverage', () => {
    const output = processClashProfile(stringify({ ...base, ...cfg }), { sourceText: '' });
    expect(parse(output.body)).toEqual({ ...base, ...safe });
    expect(Object.keys(output).sort()).toEqual(['body', 'coverage']);
  });

  it.each(['节点选择', '国外媒体', '电报信息', '漏网之鱼'])('removes both direct choices from %s without matching substrings', name => {
    const choice = select(name, ['DIRECT', '全球直连', 'A', '直连', 'B'], { 'default-selected': 'B' });
    const others = [
      select('全球直连', ['DIRECT']), select('自定义节点选择', ['DIRECT', 'A']),
      select('国外媒体备用', ['全球直连', 'A']), select('♻️ 自动选择', ['DIRECT', 'A'], { type: 'url-test' })
    ];
    const input = {
      proxies: [node, { ...node, name: 'B' }, { name: '直连', type: 'direct' }],
      'proxy-groups': [choice, ...others], rules: ['GEOIP,CN,全球直连', 'MATCH,' + name]
    };
    const output = parse(check(input).body);
    expect(output['proxy-groups']).toEqual([{ ...choice, proxies: ['A', 'B'] }, ...others]);
    expect(output.rules).toEqual(input.rules);
  });

  it('does not leave an empty or direct-only selector when no alternative exists', () => {
    const input = { 'proxy-groups': [select('🐟 漏网之鱼', ['DIRECT', '🎯 全球直连']), select('🎯 全球直连', ['DIRECT'])],
      rules: ['MATCH,🐟 漏网之鱼'] };
    expect(() => check(input)).toThrowError(
      expect.objectContaining({ code: 'clash_no_real_nodes' }));
  });

  it('keeps provider choices and drops a removed default without inventing a replacement', () => {
    const group = select('📲 电报信息', ['DIRECT'], { use: ['Pool'], 'default-selected': 'DIRECT' });
    const result = check({
      'proxy-groups': [group],
      'proxy-providers': { Pool: { type: 'inline', payload: [node] } },
      rules: ['MATCH,📲 电报信息']
    });
    expect(parse(result.body)['proxy-groups']).toEqual([select('📲 电报信息', [], { use: ['Pool'] })]);
  });

  it('keeps a real proxy with a direct-looking name', () => {
    const group = select('🌍 国外媒体', ['DIRECT', '全球直连', 'A']);
    const result = check({
      proxies: [node, { ...node, name: '全球直连' }],
      'proxy-groups': [group], rules: ['MATCH,🌍 国外媒体']
    });
    expect(parse(result.body)['proxy-groups']).toEqual([select('🌍 国外媒体', ['全球直连', 'A'])]);
  });

  it('leaves a valid template intact, including caller-added notices', () => {
    const result = check(safe, {
      transformSections: ({ proxies, proxyGroups }) => ({
        proxies: [...proxies, { ...node, name: 'Note', server: 'notice.invalid' }],
        proxyGroups: proxyGroups.map(group => (group as { name: string }).name === '🚀 节点选择'
          ? select('🚀 节点选择', ['A', 'Note', '🎯 全球直连']) : group)
      })
    });
    const final = parse(result.body);
    expect(final['proxy-groups'][0].proxies).toEqual(['A', 'Note']);
    expect(final['proxy-groups'].slice(1)).toEqual(safeGroups.slice(1));
    expect(final.rules).toEqual(rules);
  });

  it('leaves UDP choices, empty fallbacks and existing rules intact', () => {
    const input = {
      ...safe,
      proxies: [{ ...node, udp: false }],
      'proxy-groups': safeGroups.map(g => g.name === '♻️ 自动选择'
        ? { ...g, 'exclude-filter': '.*', 'empty-fallback': 'COMPATIBLE' } : g)
    };
    expect(parse(check(input).body)).toEqual({ ...base, ...input });
    const guarded = [...rules, 'MATCH,REJECT'];
    expect(parse(check({ ...input, rules: guarded }).body).rules).toEqual(guarded);
  });
});
