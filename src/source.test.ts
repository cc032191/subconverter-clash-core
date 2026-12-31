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

  it('prefers explicit false across conflicting UDP and certificate flags regardless of key order', () => {
    const makeVmess = (extra: Record<string, unknown>) =>
      'vmess://' + encodeBase64Utf8(JSON.stringify({
        v: '2', ps: 'VMessConflict', add: 'vm.example.invalid', port: 443,
        id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', tls: 'tls', ...extra
      }));

    expect(parseSourceConnection(makeVmess({ allowInsecure: false, insecure: true }))?.skipVerify).toBe(false);
    expect(parseSourceConnection(makeVmess({ allowInsecure: true, insecure: false }))?.skipVerify).toBe(false);
    expect(parseSourceConnection(makeVmess({ allowInsecure: false }))?.skipVerify).toBe(false);
    expect(parseSourceConnection(makeVmess({ allowInsecure: true }))?.skipVerify).toBe(true);
    expect(parseSourceConnection(makeVmess({ udp: true, 'udp-relay': false }))?.udp).toBe(false);
    expect(parseSourceConnection(makeVmess({ udp: false, 'udp-relay': true }))?.udp).toBe(false);

    for (const query of ['udp=0&udp-relay=1', 'udp=1&udp-relay=0', 'udp=1&udp=0', 'udp=unknown&udp-relay=off']) {
      expect(parseSourceConnection(`vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@a.invalid:443?${query}#V`)?.udp).toBe(false);
    }
    expect(parseSourceConnection('vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@a.invalid:443?udp=1&udp-relay=on#V')?.udp).toBe(true);

    for (const query of ['insecure=1&allowInsecure=0', 'allowInsecure=true&skip-cert-verify=0', 'insecure=1&insecure=0']) {
      expect(parseSourceConnection(`trojan://secret@a.invalid:443?${query}#T`)?.skipVerify).toBe(false);
    }
    expect(parseSourceConnection('trojan://secret@a.invalid:443?insecure=1&allowInsecure=true#T')?.skipVerify).toBe(true);
  });

  it('supports Hysteria2 query auth fallback while preferring userinfo', () => {
    expect(parseSourceConnection('hy2://edge.example.invalid:443?auth=query-secret#QueryAuth')).toMatchObject({
      type: 'hysteria2',
      server: 'edge.example.invalid',
      port: '443',
      credential: 'query-secret',
      name: 'QueryAuth'
    });
    expect(parseSourceConnection('hy2://@edge.example.invalid:443?auth=query-secret#EmptyUser')).toMatchObject({
      type: 'hysteria2',
      credential: 'query-secret'
    });
    expect(parseSourceConnection('hy2://primary@edge.example.invalid:443?auth=fallback#UserinfoWins')).toMatchObject({
      type: 'hysteria2',
      credential: 'primary'
    });
    expect(parseSourceConnection('hy2://user:pass@edge.example.invalid:443?auth=fallback#UserPassWins')).toMatchObject({
      type: 'hysteria2',
      credential: 'user:pass'
    });
    expect(parseSourceConnection('hy2://edge.example.invalid:443?auth=#EmptyAuth')).toBeUndefined();
  });

  it('follows upstream Hysteria2 parameter precedence and skips empty query values', () => {
    // Upstream subconverter-ng reads hop-interval -> hop_interval; camelCase hopInterval must be fallback only.
    expect(
      parseSourceConnection('hy2://pw@edge.example.invalid:443?hopInterval=30&hop_interval=10#Priority')?.hysteria2HopInterval
    ).toBe('10');
    expect(
      parseSourceConnection('hy2://pw@edge.example.invalid:443?hop-interval=20&hop_interval=10&hopInterval=30#Primary')?.hysteria2HopInterval
    ).toBe('20');
    expect(
      parseSourceConnection('hy2://pw@edge.example.invalid:443?hopInterval=30s#CamelFallback')?.hysteria2HopInterval
    ).toBe('30');

    // Empty query placeholders must not block fallback to subsequent aliases.
    expect(
      parseSourceConnection('hy2://pw@edge.example.invalid:443?hop-interval=&hop_interval=17s#EmptyHop')?.hysteria2HopInterval
    ).toBe('17');
    expect(
      parseSourceConnection('hy2://pw@edge.example.invalid:443?hop-interval=&hop_interval=&hopInterval=25s#EmptyBothHops')?.hysteria2HopInterval
    ).toBe('25');

    const emptyRateFallback = parseSourceConnection(
      'hy2://pw@edge.example.invalid:443?up=&upmbps=10mbps&down=&downmbps=1.5%20Gbps#EmptyRates'
    );
    expect(emptyRateFallback?.hysteria2Up).toBe('10 Mbps');
    expect(emptyRateFallback?.hysteria2Down).toBe('1500 Mbps');

    const snakeRateFallback = parseSourceConnection(
      'hy2://pw@edge.example.invalid:443?up=&upmbps=&up_mbps=0.5&down=&downmbps=&down_mbps=200#SnakeRates'
    );
    expect(snakeRateFallback?.hysteria2Up).toBe('500 Kbps');
    expect(snakeRateFallback?.hysteria2Down).toBe('200');
  });

  it('extracts valid Hysteria2 SHA-256 certificate pins with pinSHA256 priority', () => {
    const pinA = 'ab'.repeat(32);
    const pinAColon = Array(32).fill('AB').join(':');
    const pinB = 'cd'.repeat(32);

    expect(parseSourceConnection(`hy2://pw@edge.example.invalid:443?pinSHA256=${pinA}#Pin`)?.hysteria2Pin).toBe(pinA);
    expect(parseSourceConnection(`hy2://pw@edge.example.invalid:443?fingerprint=${pinAColon}#ColonPin`)?.hysteria2Pin).toBe(pinAColon);
    expect(
      parseSourceConnection(`hy2://pw@edge.example.invalid:443?pinSHA256=${pinA}&fingerprint=${pinB}#Priority`)?.hysteria2Pin
    ).toBe(pinA);
    expect(
      parseSourceConnection(`hy2://pw@edge.example.invalid:443?pinSHA256=&fingerprint=${pinB}#EmptyPrimary`)?.hysteria2Pin
    ).toBe(pinB);
    expect(
      parseSourceConnection(`hy2://pw@edge.example.invalid:443?pinSHA256=${pinA}&pinSHA256=${pinAColon}#EquivalentDup`)?.hysteria2Pin
    ).toBe(pinA);

    // A bad pin makes the connection unverifiable, never silently unpinned.
    expect(
      parseSourceConnection(`hy2://pw@edge.example.invalid:443?pinSHA256=${pinA}&pinSHA256=${pinB}#Conflict`)
    ).toBeUndefined();
    expect(
      parseSourceConnection('hy2://pw@edge.example.invalid:443?pinSHA256=not-a-sha256#Invalid')
    ).toBeUndefined();
  });
});
