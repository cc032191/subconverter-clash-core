import { describe, expect, it } from 'vitest';
import { parse, stringify } from 'yaml';
import {
  CLASH_RENDERER_VERSION,
  encodeBase64UrlUtf8,
  encodeBase64Utf8,
  extractConvertedProxyConnection,
  parseNodeDisplayName,
  parseSourceConnection,
  prepareClashConverterSource,
  processClashProfile
} from './index.js';

const server = 'edge.example.invalid';
const short = (json: object) => 'sudoku://' + encodeBase64UrlUtf8(JSON.stringify(json));
const compact = short({ h: server, p: 443, k: 'K1', ps: '短链接' });

describe('subconverter-ng 0.20 Clash links', () => {
  it.each(['sq', 'shadowquic'])('checks both credentials and explicit TLS flags for %s', scheme => {
    const link = scheme + '://User%40a:p%3A%23@' + server + ':443?insecure=1&skip_cert_verify=0#test';
    expect(parseSourceConnection(link)).toEqual({
      type: 'shadowquic', server, port: '443', credential: 'User@a\0p:#', name: 'test', skipVerify: false
    });
  });

  it.each([
    'sq://user@edge.invalid:443',
    'shadowquic://:password@edge.invalid:443',
    'shadowquic://u:p@edge.invalid?security=tls',
    'sudoku://@edge.invalid:443',
    'sudoku://key@edge.invalid?tls=1',
    'sudoku://not-base64',
    short({ h: server, p: 65536, k: 'K' }),
    short({ h: server, p: 443, k: '' })
  ])('rejects invalid links %s', link => {
    expect(parseSourceConnection(link)).toBeUndefined();
  });

  it.each([
    [compact, '短链接'],
    [compact + '#Override%20name', 'Override name'],
    ['sudoku://' + encodeBase64Utf8(JSON.stringify({ host: server, port: '443', key: 'K1', name: '节点', ps: 'old' })), '节点'],
    [short({ server, p: 443, key: 'K1', name: 'Primary' }), 'Primary']
  ])('decodes Sudoku metadata and prefers the fragment for %s', (link, name) => {
    expect(parseSourceConnection(link)).toEqual({ type: 'sudoku', server, port: '443', credential: 'K1', name });
    expect(parseNodeDisplayName(link)).toBe(name);
  });

  it('matches URL-encoded Sudoku keys against key even when password is present', () => {
    const link = 'sudoku://K%3A%40%2B@[2001:db8::1]:443#Key';
    expect(extractConvertedProxyConnection({
      type: 'sudoku', server: '2001:db8::1', port: 443, name: 'Key', key: 'K:@+', password: 'other'
    })).toEqual(parseSourceConnection(link));
  });

  it('verifies mixed nodes, removes markers and preserves additional converter fields', () => {
    const sourceText = [
      compact,
      'sq://User:p@' + server + ':443?insecure=0#SQ',
      'hy2://pw@' + server + ':443?ports=1000/2000-3000&up=1.5%20Gbps&hop-interval=15s-30s#HY',
      'vless://abc@' + server + ':443?encryption=example#VL'
    ].join('\n');
    const prepared = prepareClashConverterSource(sourceText, { unverifiedBehavior: 'error' });
    const names = prepared.sourceText.split('\n').map(line => parseNodeDisplayName(line));
    const proxies = [
      { type: 'sudoku', key: 'K1', 'table-type': 'prefer_ascii' },
      { type: 'shadowquic', username: 'User', password: 'p', 'skip-cert-verify': true },
      { type: 'hysteria2', password: 'pw', ports: '1000/2000-3000', obfs: 'gecko', 'bbr-profile': 'standard' },
      { type: 'vless', uuid: 'abc', encryption: 'example' }
    ].map((fields, i) => ({ ...fields, name: names[i], server, port: 443 }));
    const converted = stringify({ proxies, rules: ['MATCH,DIRECT'] });
    const result = processClashProfile(converted, { sourceText, clashMarkers: prepared.clashMarkers });
    expect(result.coverage).toMatchObject({ total: 4, missing: [] });
    expect(parse(result.body).proxies).toMatchObject([
      { name: '短链接', 'table-type': 'prefer_ascii' },
      { name: 'SQ', 'skip-cert-verify': false },
      { name: 'HY', ports: '1000/2000-3000', up: '1500 Mbps', 'hop-interval': '15-30', obfs: 'gecko', 'bbr-profile': 'standard' },
      { name: 'VL', encryption: 'example', udp: true }
    ]);
    expect(CLASH_RENDERER_VERSION).toBeGreaterThanOrEqual(5);
  });

  it.each([
    ['sudoku://K1@' + server + ':443', { type: 'sudoku', key: 'wrong', password: 'K1' }],
    ['shadowquic://u:p@' + server + ':443', { type: 'shadowquic', username: 'other', password: 'p' }],
    ['sq://u:p@' + server + ':443', { type: 'shadowquic', username: 'u', password: 'wrong' }]
  ] as const)('rejects changed credentials for %s', (sourceText, fields) => {
    const { clashMarkers, sourceText: tagged } = prepareClashConverterSource(sourceText);
    const proxies = [{ ...fields, name: parseNodeDisplayName(tagged), server, port: 443 }];
    expect(() => processClashProfile(stringify({ proxies }), {
      sourceText, clashMarkers, requireRoutingSurface: false
    })).toThrowError(expect.objectContaining({
      code: 'clash_node_identity_mismatch', details: expect.objectContaining({ fields: ['credentials'] })
    }));
  });

  it('matches Hysteria2 query auth and preserves upstream hop_interval over hopInterval end-to-end', () => {
    const sourceText = [
      `hy2://${server}?auth=query-pw#Hy2QueryAuth`,
      `hy2://pw@${server}:443?ports=1000-2000&hopInterval=30&hop_interval=10&mport=&up=&upmbps=10mbps#Hy2Precedence`
    ].join('\n');
    const prepared = prepareClashConverterSource(sourceText, { unverifiedBehavior: 'error' });
    const names = prepared.sourceText.split('\n').map(line => parseNodeDisplayName(line));
    const converted = stringify({
      proxies: [
        { name: names[0], type: 'hysteria2', server, port: 443, password: 'query-pw' },
        {
          name: names[1],
          type: 'hysteria2',
          server,
          port: 443,
          password: 'pw',
          ports: '1000-2000',
          'hop-interval': '10',
          up: '10mbps'
        }
      ],
      rules: ['MATCH,DIRECT']
    });
    const result = processClashProfile(converted, { sourceText, clashMarkers: prepared.clashMarkers });
    expect(result.coverage).toEqual({ total: 2, missing: [] });
    expect(parse(result.body).proxies).toMatchObject([
      { name: 'Hy2QueryAuth', password: 'query-pw', port: 443 },
      { name: 'Hy2Precedence', ports: '1000-2000', 'hop-interval': '10', up: '10 Mbps' }
    ]);
  });

  it('skips invalid Hysteria2 port lines in skip mode instead of aborting the whole subscription', () => {
    const sourceText = [
      `vless://abc@${server}:443?security=tls#GoodVLESS`,
      `hy2://pw@${server}:443?ports=0#ZeroPortHy2`,
      `hy2://pw@${server}:443?mport=2000&ports=3000#ConflictHy2`
    ].join('\n');
    const prepared = prepareClashConverterSource(sourceText, { unverifiedBehavior: 'skip' });
    const markedLines = prepared.sourceText.split('\n').filter(Boolean);
    expect(markedLines).toHaveLength(1);
    const vlessName = parseNodeDisplayName(markedLines[0]!);
    const converted = stringify({
      proxies: [{ name: vlessName, type: 'vless', server, port: 443, uuid: 'abc' }],
      rules: ['MATCH,DIRECT']
    });
    const result = processClashProfile(converted, { sourceText, clashMarkers: prepared.clashMarkers });
    expect(result.coverage).toEqual({
      total: 3,
      missing: [
        {
          index: 2,
          name: 'ZeroPortHy2',
          reason: expect.stringContaining('ports')
        },
        {
          index: 3,
          name: 'ConflictHy2',
          reason: expect.stringContaining('冲突')
        }
      ]
    });

    // When all lines are invalid Hysteria2 nodes in skip mode, still fail with clash_source_all_unverified.
    let caughtAll: unknown;
    try {
      prepareClashConverterSource(`hy2://pw@${server}:443?ports=0#OnlyBad`, { unverifiedBehavior: 'skip' });
    } catch (error) {
      caughtAll = error;
    }
    expect(caughtAll).toMatchObject({ code: 'clash_source_all_unverified' });

    // Error mode and passthrough mode must still throw the specific Hysteria2 error code.
    for (const behavior of ['error', 'passthrough'] as const) {
      let caught: unknown;
      try {
        prepareClashConverterSource(`hy2://pw@${server}:443?ports=0#Bad`, { unverifiedBehavior: behavior });
      } catch (error) {
        caught = error;
      }
      expect(caught).toMatchObject({ code: 'hysteria2_ports_invalid' });
    }
  });
});
