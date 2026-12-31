import { describe, expect, it } from 'vitest';
import {
  firstPortInList,
  normalizePortList,
  parseHysteria2PortSettings,
  prepareHysteria2ClashLink
} from './hysteria2.js';
import { SubconverterCoreError } from './errors.js';

describe('Hysteria2 port handling', () => {
  it('removes a single trailing comma from query port lists on the conversion copy only', () => {
    const link = 'hy2://pw@edge.invalid:443?ports=3000,&obfs-password=x+y%20z&fp=chrome#Test';
    expect(prepareHysteria2ClashLink(link)).toBe(link.replace('3000,', '3000'));
    expect(prepareHysteria2ClashLink('hy2://pw@edge.invalid?mport=1000-1020%2C'))
      .toBe('hy2://pw@edge.invalid:443?mport=1000-1020');
    expect(() => prepareHysteria2ClashLink('hy2://pw@edge.invalid?ports=3000,,4000')).toThrow();
    expect(() => prepareHysteria2ClashLink('hy2://pw@edge.invalid?ports=3000,&mport=5000')).toThrow();
  });

  it('normalizes valid port lists and extracts first port', () => {
    expect(normalizePortList(20000n)).toBe('20000');
    expect(normalizePortList(0n)).toBeUndefined();
    expect(normalizePortList(65536n)).toBeUndefined();
    expect(normalizePortList('60000-65530')).toBe('60000-65530');
    expect(normalizePortList('60000/61000-61100,62000')).toBe('60000,61000-61100,62000');
    expect(firstPortInList('60000-65530')).toBe(60000);
    expect(normalizePortList('0-100')).toBeUndefined();
    expect(normalizePortList('65530-65536')).toBeUndefined();
    expect(normalizePortList('61000-60000')).toBeUndefined();
  });

  it('defaults omitted port to 443 and splits authority port ranges for converter', () => {
    const omitted = prepareHysteria2ClashLink('hy2://secret@edge.example.invalid/?sni=edge.example.invalid#Hy2');
    expect(new URL(omitted).port).toBe('443');

    const omittedWithMport = prepareHysteria2ClashLink(
      'hysteria2://secret@edge.example.invalid?mport=60000-65530#Hy2'
    );
    const omittedUrl = new URL(omittedWithMport);
    expect(omittedUrl.port).toBe('443');
    expect(omittedUrl.searchParams.get('mport')).toBe('60000-65530');

    const range = prepareHysteria2ClashLink('hy2://secret@edge.example.invalid:20000-20010,22000/#Hy2');
    const rangeUrl = new URL(range);
    expect(rangeUrl.port).toBe('20000');
    expect(rangeUrl.searchParams.get('mport')).toBe('20000-20010,22000');

    const ipv6Range = prepareHysteria2ClashLink('hysteria2://secret@[2001:db8::1]:60000-65530#IPv6');
    const ipv6Url = new URL(ipv6Range);
    expect(ipv6Url.hostname).toBe('[2001:db8::1]');
    expect(ipv6Url.port).toBe('60000');
    expect(ipv6Url.searchParams.get('mport')).toBe('60000-65530');
  });

  it('leaves fixed-port Hysteria2 links and non-Hysteria2 links unchanged', () => {
    const fixed = 'hysteria2://secret@edge.example.invalid:60000?sni=edge.example.invalid&mport=60000-65530#Hy2';
    expect(prepareHysteria2ClashLink(fixed)).toBe(fixed);

    const vless = 'vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@edge.example.invalid:443#VLESS';
    expect(parseHysteria2PortSettings(vless)).toBeUndefined();
    expect(prepareHysteria2ClashLink(vless)).toBe(vless);
  });

  it.each([
    ['conflicting ports alias and address', 'hy2://pw@edge.invalid:4000-4010?ports=5000', 'hysteria2_ports_conflict'],
    ['conflicting aliases', 'hy2://pw@edge.invalid:443?mport=4000&ports=5000', 'hysteria2_ports_conflict'],
    ['conflicting duplicate ports', 'hy2://pw@edge.invalid:443?ports=2000&ports=3000', 'hysteria2_ports_conflict'],
    ['conflicting duplicate mport', 'hysteria2://secret@edge.example.invalid:60000?mport=60000-60100&mport=60200-60300#Bad', 'hysteria2_ports_conflict'],
    ['invalid ports', 'hy2://pw@edge.invalid:443?ports=65536', 'hysteria2_ports_invalid'],
    ['zero ports', 'hy2://pw@edge.invalid:443?ports=0', 'hysteria2_ports_invalid'],
    ['reversed ports', 'hy2://pw@edge.invalid:443?ports=3000-1000', 'hysteria2_ports_invalid'],
    ['valid plus invalid duplicate ports', 'hy2://pw@edge.invalid:443?ports=2000&ports=bad', 'hysteria2_ports_invalid'],
    ['conflicting ranges', 'hysteria2://secret@edge.example.invalid:60000-61000?mport=62000-63000#Bad', 'hysteria2_ports_conflict'],
    ['out of range port', 'hysteria2://secret@edge.example.invalid:65530-65536#Bad', 'hysteria2_ports_invalid'],
    ['reversed mport', 'hysteria2://secret@edge.example.invalid:60000?mport=65530-60000#Bad', 'hysteria2_ports_invalid'],
    ['zero port', 'hysteria2://secret@edge.example.invalid:60000?mport=0-60000#Bad', 'hysteria2_ports_invalid']
  ] as const)('rejects %s', (_label, link, expectedCode) => {
    let caught: unknown;
    try {
      parseHysteria2PortSettings(link);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(SubconverterCoreError);
    expect((caught as SubconverterCoreError).code).toBe(expectedCode);
  });

  it('accepts identical duplicate port params and ignores empty mport/ports placeholders', () => {
    expect(parseHysteria2PortSettings('hy2://pw@edge.invalid:443?ports=2000&ports=2000')).toMatchObject({
      queryRange: '2000', ports: '2000', needsFixedPort: false
    });
    expect(parseHysteria2PortSettings('hy2://pw@edge.invalid:443?ports=02000&ports=2000')?.ports).toBe('2000');
    expect(parseHysteria2PortSettings('hy2://pw@edge.invalid:443?mport=2000-2010&mport=2000-2010')?.ports).toBe('2000-2010');
    expect(parseHysteria2PortSettings('hy2://pw@edge.invalid:443?mport=&ports=3000')).toMatchObject({
      queryRange: '3000', ports: '3000', needsFixedPort: false
    });
    expect(parseHysteria2PortSettings('hy2://pw@edge.invalid:443?mport=1&ports=')?.ports).toBe('1');
    expect(parseHysteria2PortSettings('hy2://pw@edge.invalid:443?ports=')).toMatchObject({
      queryRange: undefined, ports: undefined, needsFixedPort: false
    });
    expect(() => parseHysteria2PortSettings('hy2://pw@edge.invalid:4000-4010?mport=&ports=5000')).toThrow(
      'Hysteria2 地址范围 4000-4010 与 ports 范围 5000 冲突'
    );
  });

  it('accepts equivalent normalized ports aliases and preserves fixed-port input', () => {
    const link = 'hy2://pw@edge.invalid:443?ports=04000/5000-5100';
    expect(parseHysteria2PortSettings(link)).toMatchObject({
      queryRange: '4000,5000-5100', ports: '4000,5000-5100', needsFixedPort: false
    });
    expect(prepareHysteria2ClashLink(link)).toBe(link);
    expect(parseHysteria2PortSettings(link + '&mport=4000,5000-5100')?.ports).toBe('4000,5000-5100');
  });

  it('strips empty or blank mport/ports placeholders before conversion while preserving valid values and other params', () => {
    const dupEmptyPorts = prepareHysteria2ClashLink('hy2://pw@edge.invalid:443?ports=&ports=3000#Hy2');
    expect(dupEmptyPorts).toBe('hy2://pw@edge.invalid:443?ports=3000#Hy2');
    expect(prepareHysteria2ClashLink(dupEmptyPorts)).toBe(dupEmptyPorts);

    expect(prepareHysteria2ClashLink('hy2://pw@edge.invalid:443?mport=&mport=3000#Hy2'))
      .toBe('hy2://pw@edge.invalid:443?mport=3000#Hy2');
    expect(prepareHysteria2ClashLink('hy2://pw@edge.invalid:443?mport=%20&ports=3000#Hy2'))
      .toBe('hy2://pw@edge.invalid:443?ports=3000#Hy2');
    expect(prepareHysteria2ClashLink('hy2://pw@edge.invalid:443?ports=+&ports=3000#Hy2'))
      .toBe('hy2://pw@edge.invalid:443?ports=3000#Hy2');
    expect(prepareHysteria2ClashLink('hy2://pw@edge.invalid:443?ports&ports=3000#Hy2'))
      .toBe('hy2://pw@edge.invalid:443?ports=3000#Hy2');
    expect(prepareHysteria2ClashLink('hy2://pw@edge.invalid:443?ports=#Hy2'))
      .toBe('hy2://pw@edge.invalid:443#Hy2');

    // Keeps unrelated parameters verbatim and combines cleanly with query auth escaping and authority port ranges.
    expect(
      prepareHysteria2ClashLink('hy2://pw@edge.invalid:443?sni=a.invalid&ports=&ports=3000&obfs-password=a+b%20c#Hy2')
    ).toBe('hy2://pw@edge.invalid:443?sni=a.invalid&ports=3000&obfs-password=a+b%20c#Hy2');
    expect(
      prepareHysteria2ClashLink('hy2://edge.invalid:443?auth=x;y&ports=&ports=3000#Hy2')
    ).toBe('hy2://edge.invalid:443?auth=x%3By&ports=3000#Hy2');

    const rangeWithEmptyPorts = new URL(
      prepareHysteria2ClashLink('hy2://pw@edge.invalid:2000-2010?ports=&sni=a.invalid#Hy2')
    );
    expect(rangeWithEmptyPorts.port).toBe('2000');
    expect(rangeWithEmptyPorts.searchParams.getAll('ports')).toEqual([]);
    expect(rangeWithEmptyPorts.searchParams.get('mport')).toBe('2000-2010');

    // Identical non-empty duplicate params have no empty placeholder and stay untouched.
    const identicalDup = 'hy2://pw@edge.invalid:443?ports=2000&ports=2000#Hy2';
    expect(prepareHysteria2ClashLink(identicalDup)).toBe(identicalDup);
  });
});
