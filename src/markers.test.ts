import { describe, expect, it } from 'vitest';
import {
  decodeBase64Utf8,
  encodeBase64UrlUtf8,
  encodeBase64Utf8
} from './encoding.js';
import {
  createClashMarkerPattern,
  createClashMarkerPrefix,
  formatClashMarker,
  formatMarkedNodeName,
  injectClashMarkerIntoLink
} from './markers.js';

describe('digit-only Clash temporary markers', () => {
  it('never contain ASCII letters and never match ACL4SSR region, streaming, or multiplier regexes', () => {
    const aclPatterns = [
      /(KR|Korea|KOR|首尔|韩|韓)/i,
      /(港|HK|Hong Kong|HongKong)/i,
      /(台|新北|彰化|TW|Taiwan)/i,
      /(新加坡|坡|狮城|SG|Singapore)/i,
      /(日本|东京|大阪|JP|Japan)/i,
      /(美|US|United States)/i,
      /(中国|CN|China|回国)/i,
      /(德国|DE|Germany)/i,
      /(加拿大|CA|Canada)/i,
      /(巴基斯坦|PK|Pakistan)/i,
      /(UK|GB|FR|NL|RU|AU|IN|BE|AE)/i,
      /(NF|奈飞|Netflix|IPLC|IEPL)/i,
      /\d+(?:\.\d+)?\s*(?:x|倍)/i
    ];

    const prefixes = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const prefix = createClashMarkerPrefix();
      prefixes.add(prefix);
      const token = formatClashMarker(prefix, i + 1);
      expect(token).toMatch(/^_\d{15}_\d+_$/);
      expect(token).not.toMatch(/[A-Za-z]/);
      for (const pattern of aclPatterns) {
        expect(token).not.toMatch(pattern);
      }
    }
    expect(prefixes.size).toBe(200);
  });

  it('uses trailing delimiter so index 1 never collides with index 10 or trailing digits', () => {
    const prefix = '_123456789012345_';
    const pattern = createClashMarkerPattern(prefix);
    const label1 = `${formatMarkedNodeName('香港 1', prefix, 1)}2`;
    const label10 = formatMarkedNodeName('香港 10', prefix, 10);

    expect([...label1.matchAll(pattern)].map((m) => m[1])).toEqual(['1']);
    expect([...label10.matchAll(pattern)].map((m) => m[1])).toEqual(['10']);
    // Lowercasing has zero effect on digit-only markers.
    expect([...label1.toLowerCase().matchAll(pattern)].map((m) => m[1])).toEqual(['1']);
  });

  it('injects markers into VMess ps, SSR remarks, and standard URI fragments', () => {
    const prefix = '_000000000000001_';
    const vmessLink = 'vmess://' + encodeBase64Utf8(JSON.stringify({
      v: '2', ps: 'VMess 线路', add: 'vm.example.invalid', port: 443, id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    }));
    const vmessLabel = formatMarkedNodeName('VMess 线路', prefix, 1);
    const markedVmess = injectClashMarkerIntoLink(vmessLink, 'vmess', vmessLabel);
    const parsedVmess = JSON.parse(decodeBase64Utf8(markedVmess.slice('vmess://'.length)));
    expect(parsedVmess.ps).toBe(vmessLabel);

    const ssrCore = `ssr.example.invalid:443:origin:aes-128-cfb:plain:${encodeBase64UrlUtf8('secret')}`;
    const ssrLink = 'ssr://' + encodeBase64UrlUtf8(`${ssrCore}/?remarks=${encodeBase64UrlUtf8('SSR 线路')}&obfsparam=a/?b`);
    const ssrLabel = formatMarkedNodeName('SSR 线路', prefix, 2);
    const markedSsr = injectClashMarkerIntoLink(ssrLink, 'ssr', ssrLabel);
    const decodedSsr = decodeBase64Utf8(markedSsr.slice('ssr://'.length));
    const sep = decodedSsr.indexOf('/?');
    expect(decodedSsr.slice(0, sep)).toBe(ssrCore);
    const params = new URLSearchParams(decodedSsr.slice(sep + 2));
    expect(decodeBase64Utf8(params.get('remarks')!)).toBe(ssrLabel);
    expect(params.get('obfsparam')).toBe('a/?b');

    const uriLink = 'vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@vl.example.invalid:443?security=tls#VLESS';
    const uriLabel = formatMarkedNodeName('VLESS', prefix, 3);
    const markedUri = injectClashMarkerIntoLink(uriLink, 'vless', uriLabel);
    expect(decodeURIComponent(new URL(markedUri).hash.slice(1))).toBe(uriLabel);
  });
});
