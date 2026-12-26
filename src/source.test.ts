import { describe, expect, it } from 'vitest';
import {
  decodeBase64Utf8,
  encodeBase64UrlUtf8,
  encodeBase64Utf8,
  parseNodeDisplayName,
  safeDecodeURIComponent
} from './encoding.js';
import {
  parseHysteria2Bandwidth,
  parseHysteria2HopInterval,
  parseSourceConnection
} from './source.js';

describe('encoding and source parsing edge cases', () => {
  it('round-trips UTF-8 standard Base64 and Base64URL safely', () => {
    const sample = '香港节点+/=_测试🚀';
    expect(decodeBase64Utf8(encodeBase64Utf8(sample))).toBe(sample);
    expect(decodeBase64Utf8(encodeBase64UrlUtf8(sample))).toBe(sample);
    expect(() => decodeBase64Utf8('not-valid!!!')).toThrow();
    expect(() => decodeBase64Utf8('a')).toThrow();
  });

  it('decodes malformed percent sequences without throwing', () => {
    expect(safeDecodeURIComponent('pass%zz')).toBe('pass%zz');
    expect(safeDecodeURIComponent('%E9%A6%99%E6%B8%AF')).toBe('香港');
  });

  it('parses display names for VMess, SSR, and URI fragments including # in remarks', () => {
    const vmess = 'vmess://' + encodeBase64Utf8(JSON.stringify({ ps: 'VMess 名称', add: 'a.invalid', port: 443, id: 'u' }));
    expect(parseNodeDisplayName(vmess)).toBe('VMess 名称');

    const ssr = 'ssr://' + encodeBase64UrlUtf8(
      `a.invalid:443:origin:aes-128-cfb:plain:${encodeBase64UrlUtf8('p')}/?remarks=${encodeBase64UrlUtf8('SSR 名称')}`
    );
    expect(parseNodeDisplayName(ssr)).toBe('SSR 名称');

    expect(parseNodeDisplayName('ss://YWVzLTEyOC1nY206cEBhLmludmFsaWQ6NDQz#香港#01')).toBe('香港#01');
    expect(parseNodeDisplayName('vless://u@a.invalid:443', 'fallback')).toBe('fallback');
  });

  it('parses legacy ss:// with special password characters and Base64URL SIP002 ss://', () => {
    const legacy = 'ss://' + encodeBase64Utf8('aes-128-gcm:p@ss#1?2@ss.example.invalid:8388') + '#香港#01';
    const parsedLegacy = parseSourceConnection(legacy);
    expect(parsedLegacy).toMatchObject({
      type: 'ss',
      server: 'ss.example.invalid',
      port: '8388',
      credential: 'aes-128-gcm\0p@ss#1?2',
      name: '香港#01'
    });

    // Base64URL auth with '-' and '_' characters
    const b64UrlAuth = encodeBase64UrlUtf8('aes-128-gcm:??>>??_pass');
    expect(b64UrlAuth).toMatch(/[-_]/);
    const parsedSip002 = parseSourceConnection(`ss://${b64UrlAuth}@ss.example.invalid:8388#SSUrl`);
    expect(parsedSip002).toMatchObject({
      type: 'ss',
      credential: 'aes-128-gcm\0??>>??_pass'
    });
  });

  it('parses VMess embedded TLS, UDP, and ipVersion fields', () => {
    const vmess = 'vmess://' + encodeBase64Utf8(JSON.stringify({
      v: '2',
      ps: 'VMessTLS',
      add: 'vm.example.invalid',
      port: '443',
      id: 'AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE',
      tls: 'tls',
      udp: false,
      ipVersion: 'ipv6',
      allowInsecure: true
    }));
    expect(parseSourceConnection(vmess)).toMatchObject({
      type: 'vmess',
      server: 'vm.example.invalid',
      port: '443',
      credential: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      udp: false,
      skipVerify: true,
      ipVersion: 'ipv6'
    });
  });

  it('validates Hysteria2 hop-interval and converts fractional bandwidth to integer Mihomo units', () => {
    expect(parseHysteria2HopInterval('0')).toBe('0');
    expect(parseHysteria2HopInterval('17s')).toBe('17');
    expect(parseHysteria2HopInterval('15s - 30s')).toBe('15-30');
    expect(parseHysteria2HopInterval('20-15')).toBeUndefined();
    expect(parseHysteria2HopInterval('bad')).toBeUndefined();

    expect(parseHysteria2Bandwidth('30')).toBe('30');
    expect(parseHysteria2Bandwidth('0')).toBe('0');
    expect(parseHysteria2Bandwidth('0.5')).toBe('500 Kbps');
    expect(parseHysteria2Bandwidth('1.5 Gbps')).toBe('1500 Mbps');
    expect(parseHysteria2Bandwidth('2.25 MBps')).toBe('2250 KBps');
    expect(parseHysteria2Bandwidth('-1')).toBeUndefined();
    expect(parseHysteria2Bandwidth('bad')).toBeUndefined();
  });
});
