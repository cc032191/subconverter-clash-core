# subconverter-clash-core

A zero-Node-dependency TypeScript core library for subscription share-link pre-processing and Clash / Mihomo YAML post-processing around `subconverter-ng` (and compatible `/sub` converters).

Compatible with both **Node.js** and **Cloudflare Workers** (uses only Web standard APIs + `yaml`).

## Upgrading to v1.0.5

- Use `subconverter-ng` 0.20.0 or a compatible converter for Sudoku and ShadowQUIC. If the caller filters input schemes, allow `sudoku://`, `shadowquic://` and `sq://` before calling `prepareClashConverterSource`.
- Sudoku accepts `sudoku://key@host:port` and Base64 or Base64URL JSON links. A fragment overrides the JSON `name` or `ps`. The core verifies the converted `key`.
- ShadowQUIC requires an explicit port, username and password. Both schemes map to `shadowquic`. The core verifies both credentials and honors explicit certificate verification settings.
- Hysteria2 accepts `ports` alongside `mport`. Each may appear once. The core normalizes slash and comma lists and rejects conflicting values across the two parameters and any address range.
- Public function signatures are unchanged. Include `CLASH_RENDERER_VERSION` (now `5`) in cache keys so existing profiles are regenerated.

## Features

1. **Pre-conversion input preparation** (modifies temporary conversion copies only; never mutates stored source links or Base64 output)
   - **Hysteria2 multi-port normalization**: splits authority port ranges (e.g. `:20000-20100`) into first fixed port + `?mport=20000-20100`, defaults omitted ports to `:443` per the Hysteria2 URI specification, and rejects invalid or conflicting port ranges.
   - **Digit-only Clash temporary markers**: tags links with `_<15-digit>_<index>_` (ASCII-letter free) so ACL4SSR region/streaming/multiplier regexes never misclassify nodes.
2. **Clash YAML validation & parameter restoration**
   - Validates YAML syntax, structure, duplicate names, explicit non-blank remote servers, and group/provider references (preserving YAML anchors and aliases).
   - **Strips top-level `dns`** by default so Clash / Mihomo clients manage DNS natively while preserving external alias references.
   - Verifies per-node connection identity (protocol, normalized host/IPv6, port, credentials) and computes missing-line coverage.
   - **UDP compatibility for `subconverter-ng >= 0.18`**: honors explicit `udp` / `udp-relay` values from source links and fills `udp: true` when omitted by both the link and converter for `ss`, `ssr`, `vmess`, `vless`, `trojan`, and `anytls`.
   - **Certificate verification defaults to converter**: restores `skip-cert-verify` only when explicitly declared via `insecure`, `allowInsecure`, `skip-cert-verify`, or `skip_cert_verify`; otherwise keeps converter output unchanged.
   - Restores advanced protocol parameters: Hysteria2 `ports`, `pinSHA256 -> fingerprint`, `hop-interval`, fractional-to-integer `up`/`down` bandwidth, `auth -> password`, `ip-version`, and VLESS/Trojan `ech-opts`.
   - Removes temporary markers across proxies, groups, rules, and aliases; removes `DIRECT` from node-selection groups when alternatives exist; validates partial-result references.
3. **Cache versioning & downgrade protection**
   - Exports `CLASH_RENDERER_VERSION` for cache key invalidation on upgrades.
   - Exports `evaluateClashCoverageUpdate` to prevent worse partial results from overwriting complete or better cached profiles.

## Development

```bash
npm install
npm run verify   # typecheck + unit tests + build dist/
```

## Installation via GitHub Tag

`dist/` is tracked in release tags so `npm ci --ignore-scripts` and Cloudflare Workers Builds work directly without running a post-install build step.

```json
{
  "dependencies": {
    "subconverter-clash-core": "github:cc032191/subconverter-clash-core#v1.0.5"
  }
}
```

## License

MIT
