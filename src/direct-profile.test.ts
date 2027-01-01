import { describe, expect, it } from 'vitest';
import { parse, stringify } from 'yaml';
import * as core from './index.js';

const node = { name: 'A', type: 'trojan', server: 'host.invalid', port: 443, password: 'test' };
const rules = ['MATCH,A'];
const ordinary = { proxies: [node], rules };
const options = { sourceText: '' };
const invalid = expect.objectContaining({ code: 'clash_structure_invalid' });
const yamlError = expect.objectContaining({ code: 'clash_yaml_invalid' });

describe('direct Clash profiles', () => {
  it('retires the AST helper and ignores the removed opt-in even from old JS callers', () => {
    expect(core).not.toHaveProperty('preserveClashAliases');
    const sourceText = 'trojan://test@host.invalid:443?insecure=1#A';
    const { clashMarkers } = core.prepareClashConverterSource(sourceText);
    const name = [...clashMarkers!.entries.values()][0]!.labeledName;
    const legacy = { sourceText, clashMarkers, restoreInsecure: true };
    const yaml = stringify({ proxies: [{ ...node, name }], rules: ['MATCH,' + name] });
    expect(parse(core.processClashProfile(yaml, legacy).body).proxies[0]).not.toHaveProperty('skip-cert-verify');
  });

  it.each([
    { type: 'http', url: 'https://provider.invalid/list' },
    { type: 'file', path: 'other.yaml' },
    { type: 'inline', payload: [node] }
  ])('rejects $type providers even when mixed with real proxies or notices', provider => {
    for (const proxies of [undefined, [], [node]]) {
      const yaml = stringify({ proxies, 'proxy-providers': { Pool: provider }, rules });
      for (const requireDirectProxies of [false, true]) {
        expect(() => core.processClashProfile(yaml, { ...options, requireDirectProxies, allowEmptyNodes: true }))
          .toThrowError(invalid);
      }
    }
  });

  it('rejects inherited provider configuration and dangling provider selectors', () => {
    const inherited = 'defaults: &base {proxy-providers: {Extra: {type: file, path: list.yaml}}}\n<<: *base\n';
    expect(() => core.processClashProfile(inherited + stringify(ordinary), options)).toThrowError(invalid);
    for (const attr of [{ use: ['Extra'] }, { 'include-all-providers': true }]) {
      const group = { name: 'G', type: 'select', proxies: ['A'], ...attr };
      const yaml = stringify({ ...ordinary, 'proxy-groups': [group] });
      expect(() => core.processClashProfile(yaml, options)).toThrowError(invalid);
      expect(() => core.processClashProfile(stringify(ordinary), {
        ...options, transformSections: () => ({ proxyGroups: [group] })
      })).toThrowError(invalid);
    }
  });

  it('keeps rule providers and their rule references', () => {
    const input = {
      ...ordinary, 'rule-providers': { Local: { type: 'file', behavior: 'domain', path: './rules.yaml' } },
      rules: ['RULE-SET,Local,A', 'MATCH,A']
    };
    expect(parse(core.processClashProfile(stringify({ ...input, dns: {} }), options).body)).toEqual(input);
  });

  it('does not turn a quoted key into an active merge during serialization', () => {
    const yaml = '"<<": {dns: {enable: true}}\n' + stringify(ordinary);
    expect(() => core.processClashProfile(yaml, options)).toThrowError(yamlError);
  });

  it('rejects cycles introduced by a transformation', () => {
    expect(() => core.processClashProfile(stringify(ordinary), {
      ...options,
      transformSections: ({ proxies }) => {
        proxies[0]!.extra = proxies;
        return { proxies };
      }
    })).toThrowError(yamlError);
  });

  it.each(['loop: &ref [*ref]', 'loop: &ref {child: *ref}', 'dns: &ref {child: *ref}', 'unknown: *missing'])(
    'rejects cyclic and unresolved YAML references (%s)', extra => {
      expect(() => core.processClashProfile(extra + '\n' + stringify(ordinary), options)).toThrowError(yamlError);
    }
  );

  it('keeps the alias limit and long integer precision while stripping DNS', () => {
    const large = '900719925474099312345';
    const yaml = 'dns: &d {enable: true}\ncopy: *d\ncopy2: *d\n' + stringify(ordinary).replace('password: test', 'password: ' + large);
    expect(() => core.processClashProfile(yaml, { ...options, maxAliasCount: 1 })).toThrowError(yamlError);
    const result = parse(core.processClashProfile(yaml, options).body, { intAsBigInt: true });
    expect(result).not.toHaveProperty('dns');
    expect(result.copy2.enable).toBe(true);
    expect(String(result.proxies[0].password)).toBe(large);
  });

  it('isolates aliased group members when adding a notice, even when a callback mutates its copy', () => {
    const yaml = stringify(ordinary) + `proxy-groups:
  - {name: G1, type: select, proxies: &members [A]}
  - {name: G2, type: select, proxies: *members}
mirror: *members
`;
    const out = core.processClashProfile(yaml, {
      ...options,
      transformSections: ({ proxies, proxyGroups }) => {
        (proxyGroups[0] as { proxies: string[] }).proxies.push('Notice');
        return { proxies: [...proxies, { ...node, name: 'Notice' }], proxyGroups };
      }
    });
    const result = parse(out.body);
    expect(result['proxy-groups'][0].proxies).toEqual(['A', 'Notice']);
    expect(result['proxy-groups'][1].proxies).toEqual(['A']);
    expect(result.mirror).toEqual(['A']);
  });
});
