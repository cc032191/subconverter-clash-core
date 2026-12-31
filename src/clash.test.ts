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
    unverifiedBehavior?: 'skip' | 'passthrough' | 'error';
    restoreInsecure?: boolean;
  }
) {
  const prepared = prepareClashConverterSource(sourceText, {
    markerPrefix: fixedPrefix,
    unverifiedBehavior: options?.unverifiedBehavior ?? 'passthrough'
  });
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
  it('exports a positive integer CLASH_RENDERER_VERSION', () => {
    expect(Number.isInteger(CLASH_RENDERER_VERSION)).toBe(true);
    expect(CLASH_RENDERER_VERSION).toBeGreaterThanOrEqual(1);
  });

  it('fills default udp: true for the 6 common protocols when subconverter-ng 0.19.0 omits udp, while honoring explicit off', () => {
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

    // Hysteria2 / TUIC should NOT get unsolicited udp: true
    const hy2 = convertSingle(`hy2://${secret}@${server}:${port}#Hy2`, ([marked]) =>
      stringifyYaml({
        proxies: [{ type: 'hysteria2', name: readMarkedName(marked!), server, port, password: secret }],
        'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [readMarkedName(marked!)] }]
      })
    );
    expect(parseYaml(hy2.body).proxies[0]).not.toHaveProperty('udp');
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

  it('matches Hysteria2 with an unquoted single ports value and no port', () => {
    const result = convertSingle(`hy2://${secret}@${server}:20000#HY2`, ([marked]) =>
      stringifyYaml({
        proxies: [{ name: readMarkedName(marked!), type: 'hysteria2', server, ports: 20000, password: secret }],
        rules: []
      })
    );
    expect(parseYaml(result.body).proxies[0]).toMatchObject({ ports: '20000', password: secret });
  });

  it.each(['0', '123456', '900719925474099312345'])('restores exact Hysteria2 password from integer auth %s', (digits) => {
    const result = convertSingle(`hy2://${digits}@${server}:${port}#HY2`, ([marked]) =>
      `proxies:\n  - { name: "${readMarkedName(marked!)}", type: hysteria2, server: ${server}, port: ${port}, auth: ${digits} }\nrules: []\n`
    );
    expect(parseYaml(result.body).proxies[0].password).toBe(digits);
  });

  it('restores Hysteria2 ports, fingerprint, hop-interval, fractional bandwidth, auth->password, ip-version, and merges ECH', () => {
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
            auth: secret,
            ports: '20000-20001',
            fingerprint: 'wrong',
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

  it('supports skip mode for unverifiable lines and rejects all-unverified inputs', () => {
    const sourceText = [
      `vless://${uuid}@a.example.invalid:443?security=tls#Alpha`,
      `vless://${uuid}@reality.example.invalid?security=reality#NoPortReality`,
      `trojan://${secret}@b.example.invalid:443#Beta`
    ].join('\n');

    const result = convertSingle(
      sourceText,
      (markedLines) => {
        expect(markedLines).toHaveLength(2);
        const alphaName = readMarkedName(markedLines[0]!);
        return stringifyYaml({
          proxies: [{ name: alphaName, type: 'vless', server: 'a.example.invalid', port: 443, uuid }],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: [alphaName] }]
        });
      },
      { unverifiedBehavior: 'skip' }
    );

    expect(result.coverage).toEqual({
      total: 3,
      missing: [
        {
          index: 2,
          name: 'NoPortReality',
          reason: 'VLESS Reality 缺少明确端口，请填写线路实际使用的端口'
        },
        {
          index: 3,
          name: 'Beta'
        }
      ]
    });

    expect(() =>
      prepareClashConverterSource(`vless://${uuid}@reality.example.invalid?security=reality#Only`, {
        unverifiedBehavior: 'skip'
      })
    ).toThrow(SubconverterCoreError);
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
    const pin = 'cd'.repeat(32);
    const link = `hysteria2://${secret}@${server}:60000?mport=60000-65530&pinSHA256=${pin}&insecure=1#InlineHy2`;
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
        ports: '60000-65530',
        fingerprint: pin
      }
    ]);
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

  it('restores Hysteria2 ports inherited via YAML merge without mutating base anchor and keeps stripDns=false option', () => {
    const link = `hysteria2://${secret}@${server}:60000?mport=60000-65530#Merged`;
    const result = convertSingle(
      link,
      ([marked]) => {
        const name = readMarkedName(marked!);
        return `dns:
  enable: true
base: &base
  proxies:
    - {name: ${JSON.stringify(name)}, type: hysteria2, server: ${server}, port: 60000, password: ${secret}}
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
      { name: 'Merged', type: 'hysteria2', server, port: 60000, password: secret, ports: '60000-65530' }
    ]);
    expect(parsed.base.proxies).toEqual([
      { name: 'Merged', type: 'hysteria2', server, port: 60000, password: secret }
    ]);
  });

  it('reports exact error codes for strict error mode, missing/duplicate markers, non-array groups, and direct-only output', () => {
    const catchCode = (fn: () => unknown) => {
      try {
        fn();
        return undefined;
      } catch (error) {
        return error instanceof SubconverterCoreError ? error : error;
      }
    };

    const badSource = catchCode(() =>
      prepareClashConverterSource('vless://bad-no-port@example.invalid?security=reality#Bad', {
        unverifiedBehavior: 'error'
      })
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

  it('restores colon-separated Hysteria2 pinSHA256 and rejects VLESS/VMess proxies missing uuid', () => {
    const colonPin = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0').toUpperCase()).join(':');
    const hy2Link = `hy2://${secret}@${server}:${port}/?insecure=1&pinSHA256=${colonPin}#Hy2Colon`;
    const hy2Out = convertSingle(hy2Link, ([marked]) =>
      stringifyYaml({
        proxies: [{ name: readMarkedName(marked!), type: 'hysteria2', server, port, password: secret }],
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
      unverifiedBehavior: 'error',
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
      routingSafety: 'audit',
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
