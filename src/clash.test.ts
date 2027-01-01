import { describe, expect, it, vi } from 'vitest';
import { parse as parseYaml, parseDocument, stringify as stringifyYaml } from 'yaml';
import {
  CLASH_RENDERER_VERSION,
  prepareClashConverterSource,
  processClashProfile
} from './clash.js';
import { decodeBase64Utf8, encodeBase64UrlUtf8, encodeBase64Utf8 } from './encoding.js';
import { SubconverterCoreError } from './errors.js';

vi.mock('yaml', async (importOriginal) => {
  const actual = await importOriginal<typeof import('yaml')>();
  return { ...actual, parseDocument: vi.fn(actual.parseDocument) };
});

const uuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const server = 'edge.example.invalid';
const port = 8443;
const secret = 'fixture-secret';
const fixedPrefix = '_123456789012345_';

function convertSingle(
  sourceText: string,
  buildYaml: (markedLines: string[]) => string,
  options?: {
    stripDns?: boolean;
    preserveSourceOrder?: boolean;
    requireRoutingSurface?: boolean;
    allowEmptyNodes?: boolean;
    restoreInsecure?: boolean;
  }
) {
  const prepared = prepareClashConverterSource(sourceText, { markerPrefix: fixedPrefix });
  const markedLines = prepared.sourceText.split('\n').filter(Boolean);
  const rawYaml = buildYaml(markedLines);
  return processClashProfile(rawYaml, {
    sourceText,
    clashMarkers: prepared.clashMarkers,
    stripDns: options?.stripDns,
    preserveSourceOrder: options?.preserveSourceOrder,
    requireRoutingSurface: options?.requireRoutingSurface,
    allowEmptyNodes: options?.allowEmptyNodes,
    restoreInsecure: options?.restoreInsecure
  });
}

function readMarkedName(line: string): string {
  if (line.startsWith('vmess://')) {
    const raw = line.slice('vmess://'.length);
    return JSON.parse(decodeBase64Utf8(raw)).ps as string;
  }
  if (line.startsWith('ssr://')) {
    const raw = line.slice('ssr://'.length);
    const decoded = decodeBase64Utf8(raw);
    const params = new URLSearchParams(decoded.slice(decoded.indexOf('/?') + 2));
    return decodeBase64Utf8(params.get('remarks')!);
  }
  return decodeURIComponent(new URL(line).hash.slice(1));
}

describe('Clash conversion core', () => {
  it('cleans broken UTF-16 without changing emoji or leaving a marker in the output', () => {
    const label = '🇭🇰\uD800香港\uDC00';
    const result = convertSingle('trojan://pw@edge.invalid:443#' + label, ([line]) => {
      const name = readMarkedName(line!);
      expect(name).toBe('🇭🇰�香港� ' + fixedPrefix + '1_');
      return stringifyYaml({
        proxies: [{ name, type: 'trojan', server: 'edge.invalid', port: 443, password: 'pw' }],
        rules: ['MATCH,' + name]
      });
    });
    expect(parseYaml(result.body).rules).toEqual(['MATCH,🇭🇰�香港�']);
    expect(result.body).not.toContain(fixedPrefix);
  });

  it.each([
    [true, null, 'clash_structure_invalid'],
    [true, { type: 'ss' }, 'clash_structure_invalid'],
    [true, { name: 12 }, 'clash_structure_invalid'],
    [true, { name: '' }, 'clash_node_count_mismatch'],
    [true, { name: 'Extra' }, 'clash_node_count_mismatch'],
    [false, { name: 12 }, 'clash_node_count_mismatch']
  ] as const)('preserves name versus count error priority (%s, %j)', (requireDirectProxies, extra, code) => {
    const node = { name: 'A', type: 'trojan', server, port, password: secret };
    expect(() => processClashProfile(stringifyYaml({ proxies: [node, extra], rules: [] }), {
      sourceText: '', requireDirectProxies, maxDirectProxies: 1
    })).toThrowError(expect.objectContaining({ code }));
  });

  it('checks all direct names before reporting a blank server or duplicate marker', () => {
    const { clashMarkers } = prepareClashConverterSource('trojan://pw@edge.invalid:443#A', { markerPrefix: fixedPrefix });
    const node = { name: 'A ' + fixedPrefix + '1_', type: 'trojan', server: 'edge.invalid', port: 443, password: 'pw' };
    for (const proxies of [[{ ...node, server: '' }, null], [node, { ...node }, { ...node, name: 1 }]]) {
      expect(() => processClashProfile(stringifyYaml({ proxies, rules: [] }), {
        sourceText: '', clashMarkers, requireDirectProxies: true
      })).toThrowError(expect.objectContaining({ code: 'clash_structure_invalid' }));
    }
  });

  it('exports a positive integer CLASH_RENDERER_VERSION', () => {
    expect(Number.isInteger(CLASH_RENDERER_VERSION)).toBe(true);
    expect(CLASH_RENDERER_VERSION).toBeGreaterThanOrEqual(1);
  });

  it('fills default udp: true for the 6 common protocols when the converter omits udp, while honoring explicit off', () => {
    const ssAuth = encodeBase64UrlUtf8(`aes-128-gcm:${secret}`);
    const ssrCore = `${server}:${port}:origin:aes-128-cfb:plain:${encodeBase64UrlUtf8(secret)}`;
    const cases = [
      [`ss://${ssAuth}@${server}:${port}#SS`, { type: 'ss', cipher: 'aes-128-gcm', password: secret }],
      [`ssr://${encodeBase64UrlUtf8(ssrCore)}`, { type: 'ssr', cipher: 'aes-128-cfb', password: secret }],
      [`vmess://${encodeBase64Utf8(JSON.stringify({ add: server, port, id: uuid, ps: 'VMess' }))}`, { type: 'vmess', uuid }],
      [`vless://${uuid}@${server}:${port}#VLESS`, { type: 'vless', uuid }],
      [`trojan://${secret}@${server}:${port}#Trojan`, { type: 'trojan', password: secret }],
      [`anytls://${secret}@${server}:${port}#AnyTLS`, { type: 'anytls', password: secret }]
    ] as const;

    for (const [link, fields] of cases) {
      // Converter omits udp -> core fills udp: true
      const filled = convertSingle(link, ([marked]) =>
        stringifyYaml({
          proxies: [{ ...fields, name: readMarkedName(marked!), server, port }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        })
      );
      expect(parseYaml(filled.body).proxies[0].udp).toBe(true);

      // Converter explicitly outputs udp: false and source link did not specify -> keep false
      const keptFalse = convertSingle(link, ([marked]) =>
        stringifyYaml({
          proxies: [{ ...fields, name: readMarkedName(marked!), server, port, udp: false }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        })
      );
      expect(parseYaml(keptFalse.body).proxies[0].udp).toBe(false);
    }

    // Explicit source link disable overrides converter udp: true
    for (const flag of ['udp=0', 'udp=false', 'udp-relay=0', 'udp=off', 'udp-relay=no']) {
      const disabled = convertSingle(`vless://${uuid}@${server}:${port}?${flag}#VLESS`, ([marked]) =>
        stringifyYaml({
          proxies: [{ type: 'vless', name: readMarkedName(marked!), server, port, uuid, udp: true }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        })
      );
      expect(parseYaml(disabled.body).proxies[0].udp).toBe(false);
    }
  });

  it.each([
    ['hy', secret, { type: 'hysteria', 'auth-str': secret }],
    ['hy2', secret, { type: 'hysteria2', password: secret }],
    ['tuic', `${uuid}:${secret}`, { type: 'tuic', uuid, password: secret }],
    ['sq', `user:${secret}`, { type: 'shadowquic', username: 'user', password: secret }],
    ['sudoku', secret, { type: 'sudoku', key: secret }]
  ] as const)('preserves the converter UDP field exactly for %s', (scheme, auth, fields) => {
    for (const [query, udp] of [
      ['', undefined], ['udp=0', undefined], ['udp=1', undefined],
      ['udp=0', true], ['udp-relay=1', false], ['udp=1&udp-relay=0', true]
    ] as const) {
      const link = `${scheme}://${auth}@${server}:${port}?${query}#Test`;
      const result = convertSingle(link, ([marked]) => {
        const name = readMarkedName(marked!);
        return stringifyYaml({ proxies: [{ ...fields, name, server, port, udp }], rules: ['MATCH,' + name] });
      });
      const proxy = parseYaml(result.body).proxies[0];
      if (udp === undefined) expect(proxy).not.toHaveProperty('udp');
      else expect(proxy.udp).toBe(udp);
    }
  });

  it('still restores other fields for inline Hysteria2 nodes while retaining converter UDP', () => {
    const link = `hysteria2://${secret}@${server}:${port}?udp=0&ports=2000-2010&hop-interval=17s#Inline`;
    const result = convertSingle(link, ([marked]) => stringifyYaml({
      'proxy-providers': { Pool: { type: 'inline', payload: [{
        name: readMarkedName(marked!), server, port, ports: '2000-2010', type: 'hysteria2', password: secret, udp: true
      }] } },
      'proxy-groups': [{ name: 'Proxy', type: 'select', use: ['Pool'] }]
    }));
    expect(parseYaml(result.body)['proxy-providers'].Pool.payload[0]).toMatchObject({
      name: 'Inline', udp: true, 'hop-interval': '17'
    });
  });

  it('preserves the converter default and supports opt-in restoration of insecure links', () => {
    // Unspecified in link -> keep converter value (even true or omitted)
    const unspecifiedTrue = convertSingle(`trojan://${secret}@${server}:${port}#Trojan`, ([marked]) =>
      stringifyYaml({
        proxies: [{ type: 'trojan', name: readMarkedName(marked!), server, port, password: secret, 'skip-cert-verify': true }],
        'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
      })
    );
    expect(parseYaml(unspecifiedTrue.body).proxies[0]['skip-cert-verify']).toBe(true);

    const unspecifiedOmitted = convertSingle(`trojan://${secret}@${server}:${port}#Trojan`, ([marked]) =>
      stringifyYaml({
        proxies: [{ type: 'trojan', name: readMarkedName(marked!), server, port, password: secret }],
        'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
      })
    );
    expect(parseYaml(unspecifiedOmitted.body).proxies[0]).not.toHaveProperty('skip-cert-verify');

    // The compatibility switch restores explicit aliases.
    for (const [param, expected] of [
      ['insecure=1', true],
      ['allowInsecure=true', true],
      ['skip-cert-verify=1', true],
      ['insecure=0', false],
      ['allowInsecure=false', false],
      ['skip-cert-verify=0', false]
    ] as const) {
      const result = convertSingle(
        `vless://${uuid}@${server}:${port}?security=tls&${param}#VLESS`,
        ([marked]) =>
          stringifyYaml({
            proxies: [{
              type: 'vless', name: readMarkedName(marked!), server, port, uuid, tls: true,
              'skip-cert-verify': !expected
            }],
            'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        }),
        { restoreInsecure: true }
      );
      expect(parseYaml(result.body).proxies[0]['skip-cert-verify']).toBe(expected);
    }

    // VLESS Reality ignores insecure=1
    const reality = convertSingle(
      `vless://${uuid}@${server}:${port}?security=reality&insecure=1#Reality`,
      ([marked]) =>
        stringifyYaml({
          proxies: [{ type: 'vless', name: readMarkedName(marked!), server, port, uuid, tls: true }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        })
    );
    expect(parseYaml(reality.body).proxies[0]).not.toHaveProperty('skip-cert-verify');
  });

  it('strips top-level dns by default while preserving YAML aliases referenced outside dns', () => {
    const link = `vless://${uuid}@${server}:${port}?security=tls&ech=ech.example.invalid+https://dns.example.invalid/dns-query#ECH`;
    const result = convertSingle(link, ([marked]) => {
      const name = readMarkedName(marked!);
      return `mode: rule
dns:
  enable: true
  nameserver: &shared_dns
    - 223.5.5.5
proxies:
  - {name: ${JSON.stringify(name)}, type: vless, server: ${server}, port: ${port}, uuid: ${uuid}, tls: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [${JSON.stringify(name)}]}
meta:
  kept-from-anchor: *shared_dns
rules:
  - MATCH,Proxy
`;
    });
    const parsed = parseYaml(result.body);
    expect(parsed).not.toHaveProperty('dns');
    expect(parsed.meta['kept-from-anchor']).toEqual(['223.5.5.5']);
    expect(parsed.proxies[0]).toMatchObject({
      name: 'ECH',
      udp: true,
      'ech-opts': { enable: true, 'query-server-name': 'ech.example.invalid' }
    });
  });

  it('strips dns even on notice-only empty proxy lists when allowEmptyNodes is enabled', () => {
    const result = processClashProfile('dns:\n  enable: true\nproxies: []\n', {
      sourceText: '',
      allowEmptyNodes: true,
      requireRoutingSurface: false
    });
    expect(parseYaml(result.body)).toEqual({ proxies: [] });
  });

  it('matches Hysteria2 with a string ports value and no port', () => {
    const result = convertSingle(`hy2://${secret}@${server}:20000#HY2`, ([marked]) =>
      stringifyYaml({
        proxies: [{ name: readMarkedName(marked!), type: 'hysteria2', server, ports: '20000', password: secret }],
        rules: []
      })
    );
    expect(parseYaml(result.body).proxies[0]).toMatchObject({ ports: '20000', password: secret });
  });

  it('rejects Hysteria2 proxies that output legacy auth without password', () => {
    let caught: unknown;
    try {
      convertSingle(`hy2://${secret}@${server}:${port}#HY2`, ([marked]) =>
        stringifyYaml({
          proxies: [{ name: readMarkedName(marked!), type: 'hysteria2', server, port, auth: secret }],
          rules: []
        })
      );
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(SubconverterCoreError);
    expect((caught as SubconverterCoreError).code).toBe('clash_node_identity_mismatch');
    expect((caught as SubconverterCoreError).details?.fields).toEqual(['credentials']);
  });

  it('normalizes Hysteria2 hop-interval and fractional bandwidth, restores ip-version, merges ECH, and keeps converter ports/fingerprint', () => {
    const pin = 'ab'.repeat(32);
    const hy2Link = `hy2://${secret}@${server}:20000-20010?pinSHA256=${pin}&hopInterval=15s-30s&up=1.5%20Gbps&down=0.5&ip_version=ipv4-prefer&insecure=1#HY2`;
    const echLink = `vless://${uuid}@${server}:${port}?security=tls&ech=ech.example.invalid%2Bhttps%3A%2F%2Fdns.example.invalid%2Fdns-query&ipVersion=ipv6#ECH`;
    const sourceText = `${hy2Link}\n${echLink}`;

    const result = convertSingle(sourceText, ([mHy2, mEch]) =>
      stringifyYaml({
        proxies: [
          {
            name: readMarkedName(mHy2!),
            type: 'hysteria2',
            server,
            port: 20000,
            password: secret,
            ports: '20000-20010',
            fingerprint: pin,
            'skip-cert-verify': false
          },
          {
            name: readMarkedName(mEch!),
            type: 'vless',
            server,
            port,
            uuid,
            tls: true,
            'ech-opts': { enable: true, config: 'stale', 'extra-opt': 'keep' }
          }
        ],
        'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(mHy2!), readMarkedName(mEch!)] }],
        rules: ['MATCH,Proxy']
      })
    );

    const parsed = parseYaml(result.body);
    expect(parsed.proxies[0]).toMatchObject({
      name: 'HY2',
      password: secret,
      ports: '20000-20010',
      fingerprint: pin,
      'hop-interval': '15-30',
      up: '1500 Mbps',
      down: '500 Kbps',
      'ip-version': 'ipv4-prefer',
      'skip-cert-verify': false
    });
    expect(parsed.proxies[1]).toMatchObject({
      name: 'ECH',
      udp: true,
      'ip-version': 'ipv6',
      'ech-opts': { enable: true, 'query-server-name': 'ech.example.invalid', 'extra-opt': 'keep' }
    });
    expect(parsed.proxies[1]['ech-opts']).not.toHaveProperty('config');
  });

  it('prevents non-Korean nodes from matching ACL4SSR Korean group and removes DIRECT from node selector', () => {
    const sourceText = [
      `vless://${uuid}@hk.example.invalid:${port}#香港 01`,
      `vless://${uuid}@jp.example.invalid:${port}#日本 01`,
      `vless://${uuid}@us.example.invalid:${port}#美国 01`
    ].join('\n');

    const prepared = prepareClashConverterSource(sourceText);
    const markedNames = prepared.sourceText.split('\n').map(readMarkedName);
    const hosts = ['hk.example.invalid', 'jp.example.invalid', 'us.example.invalid'];
    const proxies = markedNames.map((name, i) => ({ name, type: 'vless', server: hosts[i]!, port, uuid }));
    const pick = (re: RegExp) => markedNames.filter((name) => re.test(name));

    const regionGroups = [
      { name: '🇭🇰 香港节点', type: 'url-test', proxies: pick(/(港|HK)/i) },
      { name: '🇯🇵 日本节点', type: 'url-test', proxies: pick(/(日本|JP)/i) },
      { name: '🇺🇸 美国节点', type: 'url-test', proxies: pick(/(美|US)/i) },
      { name: '🇰🇷 韩国节点', type: 'url-test', proxies: pick(/(KR|Korea|韩)/i) }
    ].filter((g) => g.proxies.length > 0);

    const output = processClashProfile(
      stringifyYaml({
        proxies,
        'proxy-groups': [
          {
            name: '🚀 节点选择',
            type: 'select',
            proxies: ['DIRECT', ...regionGroups.map((g) => g.name), ...markedNames],
            'default-selected': 'DIRECT'
          },
          { name: '🎯 全球直连', type: 'select', proxies: ['DIRECT'] },
          ...regionGroups
        ],
        rules: ['MATCH,🚀 节点选择']
      }),
      { sourceText, clashMarkers: prepared.clashMarkers }
    );

    expect(output.body).not.toContain(prepared.clashMarkers!.prefix);
    const parsed = parseYaml(output.body);
    expect(parsed['proxy-groups'].map((g: { name: string }) => g.name)).toEqual([
      '🚀 节点选择',
      '🎯 全球直连',
      '🇭🇰 香港节点',
      '🇯🇵 日本节点',
      '🇺🇸 美国节点'
    ]);
    expect(parsed['proxy-groups'][0]).toEqual({
      name: '🚀 节点选择',
      type: 'select',
      proxies: ['🇭🇰 香港节点', '🇯🇵 日本节点', '🇺🇸 美国节点', '香港 01', '日本 01', '美国 01'],
      'default-selected': '🇭🇰 香港节点'
    });
    expect(parsed['proxy-groups'][1].proxies).toEqual(['DIRECT']);
  });

  it('keeps literal $ tokens in duplicate names and supports preserveSourceOrder', () => {
    const label = "West $$ $& $` $' $1";
    const linkA = `anytls://${secret}@a.example.invalid:${port}#${encodeURIComponent(label)}`;
    const linkB = `anytls://${secret}@b.example.invalid:${port}#${encodeURIComponent(label)}`;
    const sourceText = `${linkA}\r${linkB}`;

    const result = convertSingle(
      sourceText,
      ([mA, mB]) => {
        const nameA = readMarkedName(mA!);
        const nameB = readMarkedName(mB!);
        return stringifyYaml({
          proxies: [
            { name: nameB, type: 'anytls', server: 'b.example.invalid', port, password: secret },
            { name: nameA, type: 'anytls', server: 'a.example.invalid', port, password: secret }
          ],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [nameB, nameA] }],
          rules: [`DOMAIN,a.invalid,${nameA}`, `DOMAIN,b.invalid,${nameB}`]
        });
      },
      { preserveSourceOrder: true }
    );

    const parsed = parseYaml(result.body);
    // Ordered back to A then B, with deduplicated names assigned in final source order
    expect(parsed.proxies.map((p: { server: string }) => p.server)).toEqual(['a.example.invalid', 'b.example.invalid']);
    expect(parsed.proxies.map((p: { name: string }) => p.name)).toEqual([label, `${label}（2）`]);
    expect(parsed.rules).toEqual([`DOMAIN,a.invalid,${label}`, `DOMAIN,b.invalid,${label}（2）`]);
  });

  it('handles unescaped % in credentials, Base64URL ss/ssr, IPv6 normalization, and hysteria auth fallback', () => {
    const rawSecret = 'pass%zz';
    const hy1 = `hysteria://${rawSecret}@${server}:${port}?auth=#Hy1`;
    const ipv6 = `vless://${uuid}@[2001:0db8::1]:${port}#IPv6`;
    const sourceText = `${hy1}\n${ipv6}`;

    const result = convertSingle(sourceText, ([mHy1, mIpv6]) =>
      stringifyYaml({
        proxies: [
          { name: readMarkedName(mHy1!), type: 'hysteria', server, port, 'auth-str': rawSecret },
          { name: readMarkedName(mIpv6!), type: 'vless', server: '2001:db8::1', port, uuid }
        ],
        'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(mHy1!), readMarkedName(mIpv6!)] }]
      })
    );
    const parsed = parseYaml(result.body);
    expect(parsed.proxies).toHaveLength(2);
    expect(parsed.proxies[0].name).toBe('Hy1');
    expect(parsed.proxies[1].name).toBe('IPv6');
  });

  it('keeps original positions for repaired links, later omissions and identity errors', () => {
    const sourceText = [
      '', '  ', 'hy2://pw@edge.invalid?ports=&ports=3000#Repaired',
      '', 'trojan://ok@edge.invalid:443#Good'
    ].join('\r\n');
    const prepared = prepareClashConverterSource(sourceText, { markerPrefix: fixedPrefix });
    const lines = prepared.sourceText.split('\n');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain(':443?ports=3000');
    const markers = prepared.clashMarkers!;
    expect([...markers.entries.values()].map(e => [e.lineIndex, e.sourcePosition, e.marker]))
      .toEqual([[2, 1, fixedPrefix + '3_'], [4, 2, fixedPrefix + '5_']]);
    const proxies = [
      { name: readMarkedName(lines[0]!), type: 'hysteria2', password: 'pw', server: 'edge.invalid', port: 443 },
      { name: readMarkedName(lines[1]!), type: 'trojan', password: 'ok', server: 'edge.invalid', port: 443 }
    ];
    const convert = () => processClashProfile(stringifyYaml({ proxies, rules: ['MATCH,' + readMarkedName(lines[1]!)] }), {
      sourceText, clashMarkers: markers
    });
    expect(convert().coverage).toEqual({ total: 2, missing: [] });
    proxies.shift();
    expect(convert().coverage).toEqual({ total: 2, missing: [{ index: 1, name: 'Repaired' }] });
    proxies[0]!.password = 'other';
    expect(convert).toThrowError(expect.objectContaining({
      code: 'clash_node_identity_mismatch',
      details: expect.objectContaining({ sourceIndex: 4, nodeIndex: 2, fields: ['credentials'] })
    }));
  });

  it('preserves intentional blank input and reports the first error if every node is unusable', () => {
    const blank = '\n  \r\n';
    expect(prepareClashConverterSource(blank)).toEqual({ sourceText: blank, clashMarkers: undefined });
    expect(() => prepareClashConverterSource(blank + 'hy2://pw@edge.invalid:443?ports=0#Bad\nnot a link'))
      .toThrowError(expect.objectContaining({
        code: 'hysteria2_ports_invalid',
        details: expect.objectContaining({ sourceIndex: 2, nodeIndex: 1, detail: expect.stringContaining('端口') })
      }));
  });

  it.each([
    'unknown://a:secret@edge.invalid:443',
    'https://edge.invalid/subscription?token=private-value',
    'http://edge.invalid:8080/redirect',
    'vless:id@edge.invalid:443',
    'tuic://@edge.invalid:443',
    'tuic://user@edge.invalid:443',
    'tuic://:pass@edge.invalid:443',
    'ss://' + encodeBase64UrlUtf8('aes-128-gcm:') + '@edge.invalid:443',
    'trojan://:secret@edge.invalid:443',
    'trojan://pw@edge.invalid',
    'anytls://pw@edge.invalid',
    'vless://id@edge.invalid?security=tls',
    'vmess://not-base64',
    'sudoku://invalid'
  ])('never sends unusable %s to the converter', line => {
    expect(() => prepareClashConverterSource(line)).toThrowError(expect.objectContaining({
      code: 'clash_source_node_invalid',
      details: expect.objectContaining({ sourceIndex: 0, nodeIndex: 1 })
    }));
    const mixed = prepareClashConverterSource(line + '\ntrojan://ok@edge.invalid:443#Good', { markerPrefix: fixedPrefix });
    expect(mixed.sourceText).toBe('trojan://ok@edge.invalid:443#Good%20' + fixedPrefix + '2_');
    expect(mixed.clashMarkers?.skipped?.get(0)).toMatchObject({ code: 'clash_source_node_invalid', index: 1 });
  });

  it('does not let legacy callers bypass the single source policy', () => {
    for (const legacyValue of ['skip', 'passthrough', 'error']) {
      const legacy = { markerPrefix: fixedPrefix, unverifiedBehavior: legacyValue };
      const prepared = prepareClashConverterSource('trojan://pw@edge.invalid:443#Good\ninvalid', legacy);
      expect(prepared.sourceText).toBe('trojan://pw@edge.invalid:443#Good%20' + fixedPrefix + '1_');
      expect(prepared.clashMarkers?.skipped?.get(1)?.index).toBe(2);
    }
  });

  it('normalizes the Shadowsocks scheme only on the marked copy, including legacy SS', () => {
    const payload = encodeBase64UrlUtf8('aes-128-gcm:secret');
    const legacy = encodeBase64UrlUtf8('aes-128-gcm:secret@edge.invalid:443');
    const text = `shadowsocks://${payload}@edge.invalid:443#One\nShadowsocks://${legacy}#Two`;
    const copy = prepareClashConverterSource(text);
    expect(copy.sourceText.split('\n').map(line => line.split('#')[0])).toEqual([
      `ss://${payload}@edge.invalid:443`, `ss://${legacy}`
    ]);
    expect([...copy.clashMarkers!.entries.values()].map(item => item.connection.credential))
      .toEqual(['aes-128-gcm\0secret', 'aes-128-gcm\0secret']);
  });

  it.each([
    ['hy://pw@edge.invalid:443', { type: 'hysteria', 'auth-str': 'pw' }],
    ['ssh://operator:pw@edge.invalid:22', { type: 'ssh', username: 'operator', password: 'pw' }],
    ['snell://pw@edge.invalid:443', { type: 'snell', psk: 'pw' }],
    ...['socks4', 'socks4a', 'socks5h'].map(scheme => [
      scheme + '://operator:pw@edge.invalid:1080', { type: 'socks5', username: 'operator', password: 'pw' }
    ] as const)
  ] as const)('matches the converter identity for %s', (link, fields) => {
    const result = convertSingle(link, ([tagged]) => {
      const name = readMarkedName(tagged!);
      return stringifyYaml({
        proxies: [{ name, server: 'edge.invalid', port: Number(new URL(link).port), ...fields }],
        rules: ['MATCH,' + name]
      });
    });
    expect(result.coverage).toEqual({ total: 1, missing: [] });
  });

  it.each([
    ['unknown://private-value@edge.invalid:443#Bad', 'unknown', '协议'],
    ['https://edge.invalid/sub?token=private-value', 'https', '节点分享链接'],
    ['vless://@edge.invalid:443#Bad', 'vless', 'UUID'],
    ['trojan://@edge.invalid:443#Bad', 'trojan', '密码'],
    ['vless://private-value@edge.invalid?security=reality#Bad', 'vless', 'Reality'],
    ['not a link', 'other', '协议']
  ])('reports the location and a safe reason for %s', (line, protocol, reason) => {
    const prep = prepareClashConverterSource('trojan://pw@edge.invalid:443#Good\r\n\r\n' + line + '\nnot a link');
    const issue = prep.clashMarkers!.skipped!.get(2);
    expect(issue).toMatchObject({
      code: 'clash_source_node_invalid', index: 2, protocol, reason: expect.stringContaining(reason)
    });
    expect(JSON.stringify(issue)).not.toMatch(/private-value|edge\.invalid/);
    expect(prep.clashMarkers!.skipped!.get(3)?.index).toBe(3);
    try {
      prepareClashConverterSource('\r\n\r\n' + line + '\nnot a link');
      expect.fail('expected an all-invalid source to fail');
    } catch (error) {
      expect(error).toMatchObject({
        code: 'clash_source_node_invalid',
        message: expect.stringContaining('第 3 行'),
        details: { sourceIndex: 2, nodeIndex: 1, protocol, detail: expect.stringContaining(reason) }
      });
      expect(JSON.stringify(error)).not.toContain('private-value');
      expect(String(error)).not.toContain('edge.invalid');
    }
  });

  it('counts converter omissions among all nonempty input rows', () => {
    const sourceText = 'vless://' + uuid + '@a.example.invalid:443?security=tls#Alpha\n\ntrojan://pw@b.example.invalid:443#Beta';
    const result = convertSingle(sourceText, markedLines => {
      expect(markedLines).toHaveLength(2);
      const name = readMarkedName(markedLines[0]!);
      return stringifyYaml({
        proxies: [{ name, type: 'vless', server: 'a.example.invalid', port: 443, uuid }],
        'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [name] }]
      });
    });
    expect(result.coverage).toEqual({ total: 2, missing: [{ index: 2, name: 'Beta' }] });
  });

  it('rejects identity mismatch, duplicate markers, blank servers, and broken partial references', () => {
    const link = `vless://${uuid}@${server}:${port}#VLESS`;

    // Identity mismatch
    expect(() =>
      convertSingle(link, ([marked]) =>
        stringifyYaml({
          proxies: [{ name: readMarkedName(marked!), type: 'vless', server: 'tampered.invalid', port, uuid }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        })
      )
    ).toThrow(SubconverterCoreError);

    // Blank server
    expect(() =>
      convertSingle(link, ([marked]) =>
        stringifyYaml({
          proxies: [{ name: readMarkedName(marked!), type: 'vless', server: '   ', port, uuid }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        })
      )
    ).toThrow(SubconverterCoreError);

    // Partial result with empty proxy group
    expect(() =>
      convertSingle(`${link}\ntrojan://${secret}@${server}:${port}#Trojan`, ([m1]) =>
        stringifyYaml({
          proxies: [{ name: readMarkedName(m1!), type: 'vless', server, port, uuid }],
          'proxy-groups': [
            { name: 'Proxy', type: 'select', proxies: [readMarkedName(m1!)] },
            { name: 'EmptyGroup', type: 'url-test', proxies: [] }
          ]
        })
      )
    ).toThrow('Clash 部分线路的策略组或链路引用无效');
  });

  it('restores inline proxy-provider nodes and preserves external proxy-providers', () => {
    const link = `hysteria2://${secret}@${server}:60000?hop-interval=15s-30s&up=1.5%20Gbps&ip_version=ipv4-prefer#InlineHy2`;
    const result = convertSingle(link, ([marked]) => {
      const loweredName = readMarkedName(marked!).toLowerCase();
      return stringifyYaml({
        'proxy-providers': {
          Embedded: {
            type: 'inline',
            payload: [{ name: loweredName, type: 'hysteria2', server, port: 60000, password: secret }]
          },
          External: {
            type: 'http',
            url: 'https://provider.example.invalid/nodes'
          }
        },
        'proxy-groups': [{ name: 'Proxy', type: 'select', use: ['Embedded', 'External'] }],
        rules: ['MATCH,Proxy']
      });
    });

    const parsed = parseYaml(result.body);
    expect(parsed['proxy-providers'].Embedded.payload).toEqual([
      {
        name: 'inlinehy2',
        type: 'hysteria2',
        server,
        port: 60000,
        password: secret,
        up: '1500 Mbps',
        'ip-version': 'ipv4-prefer'
      }
    ]);

    // Inline proxy-provider nodes must also enforce Hysteria2 fingerprint consistency.
    const pinnedLink = `hysteria2://${secret}@${server}:60000?pinSHA256=${'ab'.repeat(32)}#InlinePinned`;
    let caught: unknown;
    try {
      convertSingle(pinnedLink, ([marked]) =>
        stringifyYaml({
          'proxy-providers': {
            Embedded: {
              type: 'inline',
              payload: [{
                name: readMarkedName(marked!),
                type: 'hysteria2',
                server,
                port: 60000,
                password: secret,
                fingerprint: 'cd'.repeat(32)
              }]
            }
          },
          'proxy-groups': [{ name: 'Proxy', type: 'select', use: ['Embedded'] }],
          rules: ['MATCH,Proxy']
        })
      );
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(SubconverterCoreError);
    expect((caught as SubconverterCoreError).code).toBe('clash_node_identity_mismatch');
    expect((caught as SubconverterCoreError).details?.fields).toEqual(['fingerprint']);
  });

  it('restores valid fixed Base64 ECH config and ignores invalid ECH payload', () => {
    const validEch = 'AFD+DQBMAAAgACAn3nTrEngc4fiRLkKaGE58fKfd6ans4Y4rO8EuVPBBFwAMAAEAAQABAAIAAQADABVjb3Zlci5leGFtcGxlLmludmFsaWQAAA==';
    for (const encoded of [validEch, encodeURIComponent(validEch)]) {
      const result = convertSingle(
        `vless://${uuid}@${server}:${port}?security=tls&ech=${encoded}#FixedECH`,
        ([marked]) =>
          stringifyYaml({
            proxies: [{ name: readMarkedName(marked!), type: 'vless', server, port, uuid, tls: true }],
            'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
          })
      );
      expect(parseYaml(result.body).proxies[0]['ech-opts']).toEqual({ enable: true, config: validEch });
    }

    const bad = convertSingle(
      `vless://${uuid}@${server}:${port}?security=tls&ech=dGVzdA==#BadECH`,
      ([marked]) =>
        stringifyYaml({
          proxies: [{ name: readMarkedName(marked!), type: 'vless', server, port, uuid, tls: true }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
        })
    );
    expect(parseYaml(bad.body).proxies[0]).not.toHaveProperty('ech-opts');
  });

  it('restores Hysteria2 hop-interval inherited via YAML merge without mutating base anchor and keeps stripDns=false option', () => {
    const link = `hysteria2://${secret}@${server}:60000?mport=60000-60100&hop-interval=15s-30s#Merged`;
    const result = convertSingle(
      link,
      ([marked]) => {
        const name = readMarkedName(marked!);
        return `dns:
  enable: true
base: &base
  proxies:
    - {name: ${JSON.stringify(name)}, type: hysteria2, server: ${server}, port: 60000, ports: 60000-60100, password: ${secret}}
<<: *base
proxy-groups:
  - {name: Proxy, type: select, proxies: [${JSON.stringify(name)}]}
`;
      },
      { stripDns: false }
    );
    const parsed = parseYaml(result.body, { merge: true });
    expect(parsed.dns).toEqual({ enable: true });
    expect(parsed.proxies).toEqual([
      { name: 'Merged', type: 'hysteria2', server, port: 60000, ports: '60000-60100', password: secret, 'hop-interval': '15-30' }
    ]);
    expect(parsed.base.proxies).toEqual([
      { name: 'Merged', type: 'hysteria2', server, port: 60000, ports: '60000-60100', password: secret }
    ]);
  });

  it('reports exact error codes for unusable sources, missing/duplicate markers, non-array groups, and direct-only output', () => {
    const catchCode = (fn: () => unknown) => {
      try {
        fn();
        return undefined;
      } catch (error) {
        return error instanceof SubconverterCoreError ? error : error;
      }
    };

    const badSource = catchCode(() =>
      prepareClashConverterSource('vless://bad-no-port@example.invalid?security=reality#Bad')
    ) as SubconverterCoreError;
    expect(badSource.code).toBe('clash_source_node_invalid');
    expect(badSource.details).toMatchObject({ nodeIndex: 1, protocol: 'vless' });

    const link = `vless://${uuid}@${server}:${port}#VLESS`;
    const missingMarker = catchCode(() =>
      convertSingle(link, () =>
        stringifyYaml({
          proxies: [{ name: 'StrippedName', type: 'vless', server, port, uuid }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: ['StrippedName'] }]
        })
      )
    ) as SubconverterCoreError;
    expect(missingMarker.code).toBe('clash_node_marker_missing');

    const dupMarker = catchCode(() =>
      convertSingle(link, ([marked]) => {
        const name = readMarkedName(marked!);
        return stringifyYaml({
          proxies: [
            { name, type: 'vless', server, port, uuid },
            { name: `${name} copy`, type: 'vless', server, port, uuid }
          ],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [name] }]
        });
      })
    ) as SubconverterCoreError;
    expect(dupMarker.code).toBe('clash_node_marker_duplicate');

    const nonArrayGroups = catchCode(() =>
      convertSingle(link, ([marked]) =>
        `proxies: [{name: ${JSON.stringify(readMarkedName(marked!))}, type: vless, server: ${server}, port: ${port}, uuid: ${uuid}}]\nproxy-groups: {bad: true}\n`
      )
    ) as SubconverterCoreError;
    expect(nonArrayGroups.code).toBe('clash_structure_invalid');

    const directOnly = catchCode(() =>
      convertSingle(link, () =>
        'proxies: [{name: Local, type: direct}]\nproxy-groups: [{name: Proxy, type: select, proxies: [Local]}]\n'
      )
    ) as SubconverterCoreError;
    expect(directOnly.code).toBe('clash_no_real_nodes');

    // Exact identical duplicate marked proxy name still reports clash_node_marker_duplicate (not clash_structure_invalid)
    const exactDup = catchCode(() =>
      convertSingle(link, ([marked]) => {
        const name = readMarkedName(marked!);
        return stringifyYaml({
          proxies: [
            { name, type: 'vless', server, port, uuid },
            { name, type: 'vless', server, port, uuid }
          ],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [name] }]
        });
      })
    ) as SubconverterCoreError;
    expect(exactDup.code).toBe('clash_node_marker_duplicate');
    expect(exactDup.details).toMatchObject({ nodeIndex: 1, protocol: 'vless' });
  });

  it.each(['top level', 'top level and inline', 'two inline providers'])(
    'rejects a reused marker across %s with its original position', placement => {
      const sourceText = `\ntrojan://first@${server}:${port}#First\n\nvless://${uuid}@${server}:${port}#Second`;
      const prepared = prepareClashConverterSource(sourceText, { markerPrefix: fixedPrefix });
      const name = readMarkedName(prepared.sourceText.split('\n')[1]!);
      const node = { name, type: 'vless', server, port, uuid };
      const copy = { ...node, name: name + ' copy' };
      const pool = (proxy: typeof node) => ({ type: 'inline', payload: [proxy] });
      const config = placement === 'top level'
        ? { proxies: [node, copy] }
        : placement === 'top level and inline'
          ? { proxies: [node], 'proxy-providers': { Pool: pool(copy) } }
          : { 'proxy-providers': { First: pool(node), Second: pool(copy) } };
      expect(() => processClashProfile(stringifyYaml({ ...config, rules: ['MATCH,DIRECT'] }), {
        sourceText, clashMarkers: prepared.clashMarkers
      })).toThrowError(expect.objectContaining({
        code: 'clash_node_marker_duplicate',
        details: { sourceIndex: 3, nodeIndex: 2, protocol: 'vless' }
      }));
    }
  );

  it('reports all identity and fingerprint mismatches without serializing the credentials', () => {
    const sourceText = `hy2://${secret}@${server}:${port}?pinSHA256=${'ab'.repeat(32)}#Test`;
    const prepared = prepareClashConverterSource(sourceText, { markerPrefix: fixedPrefix });
    const name = readMarkedName(prepared.sourceText);
    const yaml = stringifyYaml({
      proxies: [{ name, type: 'trojan', server: 'other.invalid', port: 443, password: 'changed' }],
      rules: ['MATCH,' + name]
    });
    const stringify = vi.spyOn(JSON, 'stringify');
    try {
      expect(() => processClashProfile(yaml, { sourceText, clashMarkers: prepared.clashMarkers }))
        .toThrowError(expect.objectContaining({
          code: 'clash_node_identity_mismatch',
          details: {
            sourceIndex: 0, nodeIndex: 1, protocol: 'hysteria2',
            fields: ['protocol', 'server', 'port', 'credentials', 'fingerprint']
          }
        }));
      expect(stringify.mock.calls.some(([value]) => Array.isArray(value) && value.includes(secret))).toBe(false);
    } finally {
      stringify.mockRestore();
    }
  });

  it('counts a YAML alias as a second occurrence of the same marked proxy', () => {
    const sourceText = `trojan://${secret}@${server}:${port}#Test`;
    const prepared = prepareClashConverterSource(sourceText);
    const name = readMarkedName(prepared.sourceText);
    const node = { name, type: 'trojan', server, port, password: secret };
    const yaml = stringifyYaml({
      proxies: [node],
      'proxy-providers': { Pool: { type: 'inline', payload: [node] } },
      rules: ['MATCH,DIRECT']
    });
    expect(yaml).toContain('*a1');
    expect(() => processClashProfile(yaml, { sourceText, clashMarkers: prepared.clashMarkers }))
      .toThrowError(expect.objectContaining({ code: 'clash_node_marker_duplicate' }));
  });

  it('does not let an invalid inline name reuse a top-level marker via string coercion', () => {
    const sourceText = `trojan://${secret}@${server}:${port}#Test`;
    const prepared = prepareClashConverterSource(sourceText);
    const name = readMarkedName(prepared.sourceText);
    const node = { name, type: 'trojan', server, port, password: secret };
    const yaml = stringifyYaml({
      proxies: [node],
      'proxy-providers': { Pool: { type: 'inline', payload: [{ ...node, name: [name] }] } },
      rules: ['MATCH,DIRECT']
    });
    expect(() => processClashProfile(yaml, { sourceText, clashMarkers: prepared.clashMarkers }))
      .toThrow(SubconverterCoreError);
  });

  it('strips top-level dns even when inherited through YAML merge keys (single, sequence, and nested)', () => {
    const link = `vless://${uuid}@${server}:${port}?security=tls#HK`;

    // Case 1: top-level `<<: *defaults` + explicit `dns: { enable: false }`
    const singleMerge = convertSingle(link, ([marked]) => {
      const name = readMarkedName(marked!);
      return `defaults: &defaults
  mode: rule
  dns:
    enable: true
    nameserver: []
<<: *defaults
dns:
  enable: false
proxies:
  - {name: ${JSON.stringify(name)}, type: vless, server: ${server}, port: ${port}, uuid: ${uuid}}
proxy-groups:
  - {name: Proxy, type: select, proxies: [${JSON.stringify(name)}]}
rules:
  - MATCH,Proxy
`;
    });
    const parsedSingle = parseYaml(singleMerge.body, { merge: true });
    expect(parsedSingle).not.toHaveProperty('dns');
    expect(parsedSingle.mode).toBe('rule');
    expect(parsedSingle.proxies[0]).toMatchObject({ name: 'HK', udp: true });

    // Case 2: sequence merge `<<: [*base, *override]` + nested merge inside `*inner`
    const nestedMerge = convertSingle(link, ([marked]) => {
      const name = readMarkedName(marked!);
      return `inner: &inner
  dns:
    enable: true
    nameserver: []
  allow-lan: false
base: &base
  <<: *inner
  mode: rule
override: &override
  log-level: info
<<: [*base, *override]
proxies:
  - {name: ${JSON.stringify(name)}, type: vless, server: ${server}, port: ${port}, uuid: ${uuid}}
proxy-groups:
  - {name: Proxy, type: select, proxies: [${JSON.stringify(name)}]}
rules:
  - MATCH,Proxy
`;
    });
    const parsedNested = parseYaml(nestedMerge.body, { merge: true });
    expect(parsedNested).not.toHaveProperty('dns');
    expect(parsedNested.mode).toBe('rule');
    expect(parsedNested['allow-lan']).toBe(false);
    expect(parsedNested['log-level']).toBe('info');
    expect(parsedNested.proxies[0]).toMatchObject({ name: 'HK', udp: true });
  });

  it('assigns duplicate display names in source order when preserveSourceOrder is true', () => {
    const sourceText = [
      `vless://${uuid}@a.example.invalid:${port}#同名`,
      `vless://${uuid}@b.example.invalid:${port}#同名`
    ].join('\n');
    const result = convertSingle(
      sourceText,
      ([firstLine, secondLine]) => {
        const firstMarker = readMarkedName(firstLine!).split(' ').at(-1)!;
        const secondMarker = readMarkedName(secondLine!).split(' ').at(-1)!;
        const first = `全新名称 ${firstMarker}`;
        const second = `全新名称 ${secondMarker}`;
        return stringifyYaml({
          proxies: [
            { name: second, type: 'vless', server: 'b.example.invalid', port, uuid, 'dialer-proxy': first },
            { name: first, type: 'vless', server: 'a.example.invalid', port, uuid }
          ],
          'proxy-groups': [{ name: '节点选择', type: 'select', proxies: [second, first] }],
          rules: [`MATCH,${second}`]
        });
      },
      { preserveSourceOrder: true }
    );
    const parsed = parseYaml(result.body);
    expect(parsed.proxies).toMatchObject([
      { name: '全新名称', server: 'a.example.invalid' },
      { name: '全新名称（2）', server: 'b.example.invalid', 'dialer-proxy': '全新名称' }
    ]);
    expect(parsed['proxy-groups'][0].proxies).toEqual(['全新名称（2）', '全新名称']);
    expect(parsed.rules).toEqual(['MATCH,全新名称（2）']);
  });

  it('preserves converter-provided colon-separated Hysteria2 fingerprint and rejects VLESS/VMess proxies missing uuid', () => {
    const colonPin = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0').toUpperCase()).join(':');
    const hy2Link = `hy2://${secret}@${server}:${port}/?insecure=1&pinSHA256=${colonPin}#Hy2Colon`;
    const hy2Out = convertSingle(hy2Link, ([marked]) =>
      stringifyYaml({
        proxies: [{ name: readMarkedName(marked!), type: 'hysteria2', server, port, password: secret, fingerprint: colonPin }],
        'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }],
        rules: ['MATCH,Proxy']
      })
    );
    expect(parseYaml(hy2Out.body).proxies[0]).toMatchObject({
      name: 'Hy2Colon',
      fingerprint: colonPin
    });

    const vlessLink = `vless://${uuid}@${server}:${port}#VlessBadCred`;
    const vmessLink = `vmess://${encodeBase64Utf8(JSON.stringify({ v: '2', ps: 'VmessBadCred', add: server, port, id: uuid }))}`;
    for (const [link, type, wrongField] of [
      [vlessLink, 'vless', 'password'],
      [vlessLink, 'vless', 'username'],
      [vmessLink, 'vmess', 'password'],
      [vmessLink, 'vmess', 'username']
    ] as const) {
      let caught: unknown;
      try {
        convertSingle(link, ([marked]) =>
          stringifyYaml({
            proxies: [{ name: readMarkedName(marked!), type, server, port, [wrongField]: uuid }],
            'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }],
            rules: ['MATCH,Proxy']
          })
        );
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(SubconverterCoreError);
      expect((caught as SubconverterCoreError).code).toBe('clash_node_identity_mismatch');
      expect((caught as SubconverterCoreError).details?.fields).toEqual(['credentials']);
    }
  });

  it('enforces requireDirectProxies / maxDirectProxies, runs transformSections in one YAML pass, and only re-parses DNS on root merges', () => {
    const lineA = `vless://${uuid}@a.example.invalid:${port}#香港 01`;
    const lineB = `vless://${uuid}@b.example.invalid:${port}#日本 01`;
    const sourceText = `${lineA}\n${lineB}`;
    const prepared = prepareClashConverterSource(sourceText, {
      markerPrefix: fixedPrefix
    });
    const [markedA, markedB] = prepared.sourceText.split('\n').map((line) => readMarkedName(line));

    const expectCoreCode = (yamlInput: string, expectedCode: string, maxDirectProxies = 2) => {
      let caught: unknown;
      try {
        processClashProfile(yamlInput, {
          sourceText,
          clashMarkers: prepared.clashMarkers,
          stripDns: true,
          preserveSourceOrder: true,
          requireRoutingSurface: false,
          allowEmptyNodes: false,
          requireDirectProxies: true,
          maxDirectProxies
        });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(SubconverterCoreError);
      expect((caught as SubconverterCoreError).code).toBe(expectedCode);
    };

    expectCoreCode(stringifyYaml({
      'proxy-providers': { External: { type: 'http', url: 'https://provider.example.invalid/sub' } }
    }), 'clash_structure_invalid');
    expectCoreCode(stringifyYaml({
      proxies: [],
      'proxy-providers': { External: { type: 'http', url: 'https://provider.example.invalid/sub' } }
    }), 'clash_node_count_mismatch');
    expectCoreCode(stringifyYaml({
      proxies: [{ name: '直连', type: 'direct' }],
      'proxy-providers': { External: { type: 'http', url: 'https://provider.example.invalid/sub' } }
    }), 'clash_no_real_nodes');
    expectCoreCode(stringifyYaml({
      proxies: [{ name: '直连', type: 'direct' }],
      'proxy-providers': {
        Embedded: {
          type: 'inline',
          payload: [{ name: markedA, type: 'vless', server: 'a.example.invalid', port, uuid }]
        }
      }
    }), 'clash_no_real_nodes');
    expectCoreCode(stringifyYaml({
      proxies: [
        { name: markedA, type: 'vless', server: 'a.example.invalid', port, uuid },
        { name: markedB, type: 'vless', server: 'b.example.invalid', port, uuid }
      ]
    }), 'clash_node_count_mismatch', 1);

    // Normal ACL4SSR-style config with top-level dns + transformSections: must parse YAML exactly ONCE.
    const normalYaml = stringifyYaml({
      dns: { enable: true, nameserver: ['223.5.5.5'] },
      proxies: [
        { name: markedB, type: 'vless', server: 'b.example.invalid', port, uuid },
        { name: markedA, type: 'vless', server: 'a.example.invalid', port, uuid }
      ],
      'proxy-groups': [
        { name: '🚀 节点选择', type: 'select', proxies: ['DIRECT', markedA, markedB] }
      ],
      rules: ['DOMAIN-SUFFIX,example.invalid,DIRECT', 'MATCH,🚀 节点选择']
    });
    vi.mocked(parseDocument).mockClear();
    const transformed = processClashProfile(normalYaml, {
      sourceText,
      clashMarkers: prepared.clashMarkers,
      stripDns: true,
      preserveSourceOrder: true,
      requireRoutingSurface: false,
      allowEmptyNodes: false,
      requireDirectProxies: true,
      maxDirectProxies: 2,
      transformSections: ({ proxies, proxyGroups }) => {
        expect(proxies.map((item) => item.name)).toEqual(['香港 01', '日本 01']);
        const firstGroup = proxyGroups[0] as { name: string; type: string; proxies: string[] };
        expect(firstGroup.proxies).toEqual(['香港 01', '日本 01']);
        return {
          proxies: [{ name: '使用说明', type: 'ss', server: 'notice.invalid', port: 1, cipher: 'aes-128-gcm', password: 'notice' }, ...proxies],
          proxyGroups: [{ ...firstGroup, proxies: ['香港 01', '使用说明', '日本 01'] }]
        };
      }
    });
    expect(parseDocument).toHaveBeenCalledTimes(1);
    const parsedNormal = parseYaml(transformed.body);
    expect(parsedNormal).not.toHaveProperty('dns');
    expect(parsedNormal.proxies.map((item: { name: string }) => item.name)).toEqual(['使用说明', '香港 01', '日本 01']);
    expect(parsedNormal['proxy-groups']).toEqual([
      { name: '🚀 节点选择', type: 'select', proxies: ['香港 01', '使用说明', '日本 01'] }
    ]);
    expect(parsedNormal.rules).toEqual(['DOMAIN-SUFFIX,example.invalid,DIRECT', 'MATCH,🚀 节点选择']);

    // Top-level YAML merge with inherited dns still performs round-trip verification (2 parses).
    const mergedYaml = `defaults: &defaults
  mode: rule
  dns:
    enable: true
    nameserver: []
<<: *defaults
dns:
  enable: false
proxies:
  - { name: ${JSON.stringify(markedA)}, type: vless, server: a.example.invalid, port: ${port}, uuid: ${uuid} }
  - { name: ${JSON.stringify(markedB)}, type: vless, server: b.example.invalid, port: ${port}, uuid: ${uuid} }
`;
    vi.mocked(parseDocument).mockClear();
    const mergedOut = processClashProfile(mergedYaml, {
      sourceText,
      clashMarkers: prepared.clashMarkers,
      stripDns: true,
      requireRoutingSurface: false,
      requireDirectProxies: true,
      maxDirectProxies: 2
    });
    expect(parseDocument).toHaveBeenCalledTimes(2);
    expect(parseYaml(mergedOut.body, { merge: true })).not.toHaveProperty('dns');
  });
});
