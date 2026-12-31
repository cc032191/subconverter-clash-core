import { describe, expect, it, vi } from 'vitest';
import { parse, stringify } from 'yaml';
import {
  encodeBase64UrlUtf8 as b64,
  parseNodeDisplayName,
  prepareClashConverterSource,
  prepareHysteria2ClashLink,
  processClashProfile,
  SubconverterCoreError
} from './index.js';

const base = 'hy2://pw@edge.invalid:443?';
function render(sourceText: string, fields: object, restoreInsecure = false) {
  const marked = prepareClashConverterSource(sourceText);
  const name = parseNodeDisplayName(marked.sourceText);
  const proxy = { name, type: 'hysteria2', server: 'edge.invalid', port: 443, password: 'pw', ...fields };
  const result = processClashProfile(stringify({ proxies: [proxy], rules: ['MATCH,' + name] }), {
    sourceText, clashMarkers: marked.clashMarkers, restoreInsecure
  });
  return { proxy: parse(result.body).proxies[0] };
}

describe('minimal compatibility corrections', () => {
  const pinA = 'ab'.repeat(32);
  const pinB = 'cd'.repeat(32);
  const colonPin = Array(32).fill('AB').join(':');

  it.each(['pinSHA256', 'fingerprint'])('removes empty %s placeholders only on the converter copy', key => {
    const params = 'sni=edge.invalid&obfs-password=x+y%20z&' + key + '=' + colonPin;
    const link = base + key + '=&' + key + '=%20&' + key + '=+&' + params + '&' + key + '#Sample';
    const cleaned = prepareHysteria2ClashLink(link);
    expect(cleaned).toBe(base + params + '#Sample');
    expect(prepareHysteria2ClashLink(cleaned)).toBe(cleaned);
    const marked = prepareClashConverterSource(link);
    expect(new URL(marked.sourceText).searchParams.getAll(key)).toEqual([colonPin]);
    expect(render(link, { fingerprint: pinA }).proxy.fingerprint).toBe(pinA);
    expect(() => render(link, { fingerprint: pinB })).toThrowError(expect.objectContaining({
      code: 'clash_node_identity_mismatch'
    }));
  });

  it('combines empty pin removal with encoded keys, query auth, port ranges and aliases', () => {
    const link = 'hysteria2://edge.invalid:3000-3010?auth=x;y&ports=&%70inSHA256=&fingerprint=+&fingerprint=' + pinA;
    const uri = new URL(prepareHysteria2ClashLink(link));
    expect(uri.searchParams.has('pinSHA256')).toBe(false);
    expect(uri.searchParams.getAll('fingerprint')).toEqual([pinA]);
    expect(uri.searchParams.get('auth')).toBe('x;y');
    expect(uri.searchParams.get('mport')).toBe('3000-3010');
    expect(prepareHysteria2ClashLink(base + 'pinSHA256=&fingerprint=%09#empty'))
      .toBe('hy2://pw@edge.invalid:443#empty');
    const other = 'trojan://pw@edge.invalid:443?fingerprint=chrome';
    expect(prepareHysteria2ClashLink(other)).toBe(other);
  });

  it.each([
    ['pinSHA256=xx', 'hysteria2_pin_invalid'],
    ['fingerprint=not-a-pin', 'hysteria2_pin_invalid'],
    ['pinSHA256=bad&fingerprint=' + pinA, 'hysteria2_pin_invalid'],
    ['pinSHA256=' + pinA + '&pinSHA256=bad', 'hysteria2_pin_invalid'],
    ['pinSHA256=' + pinA + '&pinSHA256=' + pinB, 'hysteria2_pin_conflict'],
    ['fingerprint=' + pinA + '&fingerprint=' + pinB, 'hysteria2_pin_conflict']
  ])('stops invalid or ambiguous source pins before conversion (%s)', (query, code) => {
    const bad = base + query + '#Bad';
    const sourceText = 'trojan://pw@edge.invalid:443#Good\n\n' + bad;
    expect(() => prepareHysteria2ClashLink(bad)).toThrowError(expect.objectContaining({ code }));
    const mixed = prepareClashConverterSource(sourceText);
    expect(mixed.sourceText.split('#')[0]).toBe('trojan://pw@edge.invalid:443');
    expect(mixed.sourceText.split('\n')).toHaveLength(1);
    expect(mixed.clashMarkers?.skipped?.get(2)).toMatchObject({
      code, index: 2, name: 'Bad', reason: expect.stringContaining('指纹')
    });
    expect(() => prepareClashConverterSource(bad)).toThrowError(expect.objectContaining({ code }));
  });

  it('does not enable insecure TLS on its own, and honors explicit verification even for Reality', () => {
    const source = 'trojan://pw@edge.invalid:443?insecure=1#Test';
    expect(render(source, { type: 'trojan' }).proxy).not.toHaveProperty('skip-cert-verify');
    expect(render(source, { type: 'trojan', 'skip-cert-verify': false }).proxy['skip-cert-verify']).toBe(false);
    const optIn = render(source, { type: 'trojan' }, true);
    expect(optIn.proxy['skip-cert-verify']).toBe(true);
    const reality = 'vless://abc@edge.invalid:443?security=reality&allowInsecure=1&insecure=0#Test';
    const fixed = render(reality, { type: 'vless', uuid: 'abc', 'skip-cert-verify': true });
    expect(fixed.proxy['skip-cert-verify']).toBe(false);
  });

  it.each([undefined, null, '', '   ', '0', '65536', '3000-2000'])(
    'leaves the converter interval alone without usable ports (%s)', ports => {
      const fields = { ports, 'hop-interval': '17s' };
      expect(render(base + 'hop-interval=17s', fields).proxy['hop-interval']).toBe('17s');
      expect(render(base + 'ports=2000-2010&hopInterval=15s-30s', { ports }).proxy)
        .not.toHaveProperty('hop-interval');
    }
  );

  it.each(['3000', 3000, '3000-3100', '3000/4000', '3000,4000'])(
    'uses the converted ports (%s) to decide whether to restore the interval', ports => {
      expect(render(base + 'hop_interval=17s', { ports, 'hop-interval': '17s' }).proxy['hop-interval']).toBe('17');
      expect(render(base + 'hopInterval=15s-30s', { ports }).proxy['hop-interval']).toBe('15-30');
    }
  );

  it('preserves working port lists and rates, fixes ignored or rejected units', () => {
    const proxy = render(base + 'ports=1000/2000&up=100Mbps&down=10mbps&hop-interval=17s', {
      ports: '1000/2000', up: '100Mbps', down: '10mbps', 'hop-interval': '17s'
    }).proxy;
    expect(proxy).toMatchObject({ ports: '1000/2000', up: '100Mbps', down: '10 Mbps', 'hop-interval': '17' });
    expect(render(base + 'up=100Mbps&down=0.5&ports=1000/2000', {
      up: '100 Mbps', down: '0.5', ports: '1000,2000'
    }).proxy).toMatchObject({ up: '100 Mbps', down: '500 Kbps', ports: '1000,2000' });
    expect(render(base + 'up=100Mbps&down=1.5%20Gbps', {}).proxy).toMatchObject({ up: '100Mbps', down: '1500 Mbps' });
  });

  it('verifies Hysteria2 fingerprint consistency without regenerating it and leaves converter ports untouched', () => {
    const pin = 'ab'.repeat(32);
    const formatted = Array(32).fill('AB').join(':');
    const wrongPin = 'cd'.repeat(32);

    // Equivalent SHA-256 fingerprint passes through untouched (no reformatting).
    expect(render(base + 'pinSHA256=' + pin + '&ports=1000/2000', {
      fingerprint: formatted,
      ports: '1000/2000'
    }).proxy).toMatchObject({ fingerprint: formatted, ports: '1000/2000' });

    // Mismatched, malformed, or dropped fingerprint is rejected as an identity mismatch.
    for (const fields of [
      { fingerprint: wrongPin },
      { fingerprint: 'not-a-valid-pin' },
      {}
    ]) {
      let caught: unknown;
      try {
        render(base + 'pinSHA256=' + pin, fields);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(SubconverterCoreError);
      expect((caught as SubconverterCoreError).code).toBe('clash_node_identity_mismatch');
      expect((caught as SubconverterCoreError).details).toMatchObject({
        sourceIndex: 0,
        nodeIndex: 1,
        protocol: 'hysteria2',
        fields: ['fingerprint']
      });
    }
  });

  it.each(['443', '2000-2010', ''])('escapes raw semicolons in query auth for %s', port => {
    const source = 'hy2://edge.invalid' + (port && ':' + port) + '?auth=x;y%3B%2B%26z&sni=a.invalid#Example';
    const link = prepareHysteria2ClashLink(source);
    expect(link).toContain('auth=x%3By%3B%2B%26z');
    expect(new URL(link).searchParams.get('auth')).toBe('x;y;+&z');
    expect(prepareHysteria2ClashLink(link)).toBe(link);
    const prepared = prepareClashConverterSource(source);
    expect([...prepared.clashMarkers!.entries.values()][0]?.connection.credential).toBe('x;y;+&z');
  });

  it('decodes each VMess / SSR payload only once while injecting markers', () => {
    const vm = b64(JSON.stringify({ add: 'vm.invalid', port: 443, id: 'abc', ps: 'vm' }));
    const ssr = b64('ssr.invalid:443:origin:aes-128-cfb:plain:' + b64('pw') + '/?remarks=' + b64('ssr'));
    const atob = vi.spyOn(globalThis, 'atob');
    try {
      const r = prepareClashConverterSource('vmess://' + vm + '\nssr://' + ssr);
      expect(r.clashMarkers?.entries.size).toBe(2);
      expect(atob).toHaveBeenCalledTimes(4); // Two bodies, SSR password and remarks.
    } finally {
      atob.mockRestore();
    }
  });
});
