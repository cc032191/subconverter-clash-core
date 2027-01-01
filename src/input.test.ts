import { describe, expect, it } from 'vitest';
import { parse, stringify } from 'yaml';
import {
  CLASH_RENDERER_VERSION, encodeBase64Utf8, evaluateClashCoverageUpdate,
  parseNodeSourceForStorage, prepareClashConverterSource, processClashProfile
} from './index.js';

const prefix = '_123456789012345_';
const good = 'trojan://pw@edge.invalid:443#Good';
const badPin = 'hy2://private-value@edge.invalid?fingerprint=chrome#Bad%20pin';
const badTuic = 'tuic://user@edge.invalid:443#NoPassword';
const proxy = (name: string) => ({ name, type: 'trojan', server: 'edge.invalid', port: 443, password: 'pw' });

describe('saving a list of share links', () => {
  it('preserves raw links, order, duplicates and positions without requiring a Clash identity', () => {
    const lines = [
      badPin, badTuic, 'hy2://pw@edge.invalid?ports=3000,#Port',
      'hy2://pw@edge.invalid?ports=4000&mport=2000#Conflict',
      'future://opaque-data#New', good, good
    ];
    const rows = parseNodeSourceForStorage(['\uFEFF# comment', '', ...lines].join('\r\n'));
    expect(rows.map(row => row.data)).toEqual(lines);
    expect(rows[0]).toEqual({
      data: badPin, name: 'Bad pin', type: 'hysteria2', lineIndex: 2, sourcePosition: 1
    });
    expect(rows.at(-1)).toMatchObject({ lineIndex: 8, sourcePosition: 7 });
  });

  it('reads encoded labels and keeps web URLs in names and ECH options', () => {
    const vmess = 'vmess://' + encodeBase64Utf8(JSON.stringify({ ps: '显示名' }));
    const lines = [vmess, good + ' https://site.invalid', good + ' wss://site.invalid/ws',
      'vless://abc@edge.invalid:443?ech=ech.invalid+https://resolver.invalid/dns', 'sq://u:p@host:80#SQ'];
    const saved = parseNodeSourceForStorage(lines.join('\n'));
    expect(saved.map(row => row.name)).toEqual([
      '显示名', 'Good https://site.invalid', 'Good wss://site.invalid/ws', '线路 4', 'SQ'
    ]);
    expect(saved[4]?.type).toBe('shadowquic');
  });

  it.each(['支持vless://', '文档%20ss://', '示例 trojan:// （示意）', '格式 hy2://?ports=3000',
    '协议 SS://、VMess://', '格式 vless://UUID', '文档 ss://example', '参考 ss://%20示例'])(
    'keeps a protocol mention in the label during storage and conversion: %s', label => {
      const link = good + ' ' + label;
      const name = 'Good ' + decodeURIComponent(label);
      expect(parseNodeSourceForStorage(link)).toMatchObject([{ name, data: link }]);
      const prepared = prepareClashConverterSource(link, { markerPrefix: prefix });
      expect(prepared.clashMarkers?.skipped).toBeUndefined();
      expect(decodeURIComponent(new URL(prepared.sourceText).hash)).toBe('#' + name + ' ' + prefix + '1_');
    }
  );

  it.each([
    'vless://abc@host:443#B',
    'VMess://' + encodeBase64Utf8(JSON.stringify({ add: 'host', port: 443, id: 'abc' })),
    'ss://' + encodeBase64Utf8('aes-128-gcm:pw@host:443'),
    'sudoku://' + encodeBase64Utf8(JSON.stringify({ h: 'host', p: 443, k: 'key' })),
    'socks5://host:1080', 'hy2://edge.invalid?auth=secret', 'tuic://user@host:443',
    'hy2://edge.invalid/?sni=example.invalid&auth=secret'
  ])('still detects a real second link after a label with a protocol mention: %s', second => {
    const joined = good + ' 支持vless:// ' + second;
    expect(() => parseNodeSourceForStorage(joined)).toThrow('多条节点链接');
    const copy = prepareClashConverterSource(good + '\n' + joined);
    expect(copy.sourceText.split('\n')).toHaveLength(1);
    expect(copy.clashMarkers?.skipped?.get(1)).toMatchObject({ index: 2, name: '线路 2' });
  });

  it.each([
    'not a link', 'ss://', 'trojan://?sni=host', 'vless://#Empty', 'hy2://private-value@:443',
    'https://example.invalid/sub?token=private-value', 'http://host:8888', 'direct://local',
    good + badTuic, good + ' ' + badPin, good + 'hy2://u@host:2000-2100', good + 'ss://YWVzOnB3@host:443',
    good + '%20wss://' + encodeBase64Utf8('aes-128-gcm:fixture@host:443') + '#Other'
  ])('reports a basic format error without saving a partial list for %s', invalid => {
    expect(() => parseNodeSourceForStorage('# comment\r\n' + good + '\n\n' + invalid))
      .toThrowError(expect.objectContaining({
        code: 'clash_source_node_invalid',
        message: expect.stringMatching(/^第 4 行(?!.*private-value)/),
        details: expect.objectContaining({ sourceIndex: 3, nodeIndex: 2 })
      }));
  });

  it('rejects an empty source even though the renderer supports notice-only input', () => {
    expect(() => parseNodeSourceForStorage(' \n # comment\n')).toThrowError(
      expect.objectContaining({ code: 'clash_source_node_invalid' })
    );
  });
});

describe('preparing a partially usable source for Clash', () => {
  it('keeps 99 of 100 nodes and reports the original skipped position without leaking credentials', () => {
    const lines = Array.from({ length: 100 }, (_, i) => i === 62 ? badPin : good + i);
    const sourceText = lines.join('\n');
    const prepared = prepareClashConverterSource(sourceText);
    expect(prepared.sourceText.split('\n')).toHaveLength(99);
    expect(prepared.sourceText).not.toContain('private-value');
    const proxies = [...prepared.clashMarkers!.entries.values()].map(e => proxy(e.labeledName));
    const result = processClashProfile(stringify({ proxies, rules: ['MATCH,DIRECT'] }), {
      sourceText, clashMarkers: prepared.clashMarkers
    });
    expect(parse(result.body).proxies).toHaveLength(99);
    expect(result.coverage).toEqual({
      total: 100, missing: [{ index: 63, name: 'Bad pin', reason: expect.stringContaining('指纹') }]
    });
    expect(JSON.stringify(result.coverage)).not.toContain('private-value');
    expect(evaluateClashCoverageUpdate({ total: 100, missing: [] }, result.coverage)).toBe('keep_complete');
    expect(CLASH_RENDERER_VERSION).toBeGreaterThan(16);
  });

  it('combines converter omissions and local skips in source order, even with blank lines and sorted output', () => {
    const sourceText = ['', badTuic, good, '', good + '2', badPin, good + '3'].join('\r\n');
    const { clashMarkers: markers } = prepareClashConverterSource(sourceText, { markerPrefix: prefix });
    const entries = [...markers!.entries.values()];
    expect(entries.map(e => [e.lineIndex, e.sourcePosition, e.marker])).toEqual([
      [2, 2, prefix + '3_'], [4, 3, prefix + '5_'], [6, 5, prefix + '7_']
    ]);
    const proxies = [proxy(entries[2]!.labeledName), proxy(entries[0]!.labeledName)];
    const render = () => processClashProfile(stringify({ proxies, rules: ['MATCH,DIRECT'] }), {
      sourceText, clashMarkers: markers, preserveSourceOrder: true
    });
    const result = render();
    expect(parse(result.body).proxies.map((p: { name: string }) => p.name)).toEqual(['Good', 'Good3']);
    expect(result.coverage).toEqual({ total: 5, missing: [
      { index: 1, name: 'NoPassword', reason: expect.stringContaining('密码') },
      { index: 3, name: 'Good2' },
      { index: 4, name: 'Bad pin', reason: expect.stringContaining('指纹') }
    ] });
    proxies[0]!.password = 'wrong';
    expect(render).toThrowError(expect.objectContaining({
      code: 'clash_node_identity_mismatch',
      details: expect.objectContaining({ sourceIndex: 6, nodeIndex: 5, fields: ['credentials'] })
    }));
    proxies[0]!.name = 'Fake ' + prefix + '2_';
    expect(render).toThrowError(expect.objectContaining({ code: 'clash_node_marker_invalid' }));
  });

  it('retains the first error and its original coordinates when no usable nodes remain', () => {
    expect(() => prepareClashConverterSource('\r\n' + badPin + '\n' + badTuic)).toThrowError(expect.objectContaining({
      code: 'hysteria2_pin_invalid', details: expect.objectContaining({ sourceIndex: 1, nodeIndex: 1 })
    }));
  });

  it('skips a pasted pair without putting the second link in coverage, and refuses an empty conversion', () => {
    const sourceText = ['# note', good + badPin, '', good].join('\n');
    const { sourceText: copy, clashMarkers } = prepareClashConverterSource(sourceText);
    expect(copy).not.toContain('private-value');
    expect(clashMarkers?.skipped?.get(1)).toMatchObject({ index: 1, name: '线路 1' });
    expect(JSON.stringify(clashMarkers?.skipped?.get(1))).not.toContain('private-value');
    const opts = { sourceText, clashMarkers, allowEmptyNodes: true };
    const name = [...clashMarkers!.entries.values()][0]!.labeledName;
    const result = processClashProfile(stringify({ proxies: [proxy(name)], rules: ['MATCH,DIRECT'] }), opts);
    expect(result.coverage).toMatchObject({ total: 2, missing: [{ index: 1, name: '线路 1' }] });
    expect(() => processClashProfile('proxies: []\nrules: []', opts)).toThrow();
  });

  it('preserves local omissions when external providers hide the rest of the coverage', () => {
    const sourceText = badPin + '\n' + good;
    const { clashMarkers } = prepareClashConverterSource(sourceText);
    const external = { type: 'http', url: 'https://provider.invalid/list' };
    const result = processClashProfile(stringify({ 'proxy-providers': { Pool: external }, rules: ['MATCH,DIRECT'] }),
      { sourceText, clashMarkers });
    expect(result.coverage).toEqual({ total: null, missing: [
      { index: 1, name: 'Bad pin', reason: expect.stringContaining('指纹') }
    ] });
  });
});
