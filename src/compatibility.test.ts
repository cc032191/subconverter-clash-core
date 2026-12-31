import { describe, expect, it, vi } from 'vitest';
import { parse, stringify } from 'yaml';
import {
  encodeBase64UrlUtf8 as b64,
  parseNodeDisplayName,
  prepareClashConverterSource,
  prepareHysteria2ClashLink,
  processClashProfile
} from './index.js';

const base = 'hy2://pw@edge.invalid:443?';
function render(sourceText: string, fields: object, restoreInsecure = false) {
  const marked = prepareClashConverterSource(sourceText, { unverifiedBehavior: 'error' });
  const name = parseNodeDisplayName(marked.sourceText);
  const proxy = { name, type: 'hysteria2', server: 'edge.invalid', port: 443, password: 'pw', ...fields };
  const result = processClashProfile(stringify({ proxies: [proxy], rules: ['MATCH,' + name] }), {
    sourceText, clashMarkers: marked.clashMarkers, restoreInsecure, routingSafety: 'audit'
  });
  return { proxy: parse(result.body).proxies[0], issues: result.routingIssues };
}

describe('minimal compatibility corrections', () => {
  it('does not enable insecure TLS on its own, and honors explicit verification even for Reality', () => {
    const source = 'trojan://pw@edge.invalid:443?insecure=1#Test';
    expect(render(source, { type: 'trojan' }).proxy).not.toHaveProperty('skip-cert-verify');
    expect(render(source, { type: 'trojan', 'skip-cert-verify': false }).proxy['skip-cert-verify']).toBe(false);
    const optIn = render(source, { type: 'trojan' }, true);
    expect(optIn.proxy['skip-cert-verify']).toBe(true);
    expect(optIn.issues).toContainEqual(expect.objectContaining({ code: 'insecure_tls', severity: 'warning' }));
    const reality = 'vless://abc@edge.invalid:443?security=reality&allowInsecure=1&insecure=0#Test';
    const fixed = render(reality, { type: 'vless', uuid: 'abc', 'skip-cert-verify': true });
    expect(fixed.proxy['skip-cert-verify']).toBe(false);
    expect(fixed.issues).toEqual([]);
  });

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

  it('preserves equivalent pin encodings and never silently accepts a changed SHA256 pin', () => {
    const pin = 'ab'.repeat(32);
    const formatted = Array(32).fill('AB').join(':');
    expect(render(base + 'pinSHA256=' + pin, { fingerprint: formatted }).proxy.fingerprint).toBe(formatted);
    expect(() => render(base + 'pinSHA256=' + pin, { fingerprint: 'cd'.repeat(32) }))
      .toThrowError(expect.objectContaining({ code: 'clash_node_identity_mismatch' }));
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
