# subconverter-clash-core

A zero-Node-dependency TypeScript core library for subscription share-link pre-processing and Clash / Mihomo YAML post-processing around `subconverter-ng` (and compatible `/sub` converters).

Compatible with both **Node.js** and **Cloudflare Workers** (uses only Web standard APIs + `yaml`).

## Using the core

Keep the original share links as `sourceText` for both calls. Send only the temporary copy to the converter. The caller supplies `convertToClash` and remains responsible for fetching and caching.

```ts
import { prepareClashConverterSource, processClashProfile } from 'subconverter-clash-core'

const prepared = prepareClashConverterSource(sourceText)
const yaml = await convertToClash(prepared.sourceText)
const result = processClashProfile(yaml, {
  sourceText,
  clashMarkers: prepared.clashMarkers
})
```

### One source policy

Preparation works on a temporary copy and does not probe the network. Each nonempty line must have a connection identity the core can verify. Supported repairs run first. If any identity cannot be read, preparation stops at that line with a `SubconverterCoreError`. No partial source is returned. The message identifies the original line and node position without including the share link or credentials.

- `details.sourceIndex` counts original lines from zero, including blanks. `details.nodeIndex` counts nonempty nodes from one. `details.protocol` and `details.detail` explain the failure.
- Unrecognized links produce `clash_source_node_invalid`. Pass one share link per line. Plain HTTP(S) addresses are not share-link entries in subconverter-ng 0.20.0. The core rewrites the `shadowsocks://` alias to `ss://` on the temporary copy. Hysteria2 port, URL and pin errors keep their specific codes. An entirely blank source remains available for notice-only inputs.
- Conversion can still omit a marked node. In a partial result, `coverage.missing` records its original node position and name. An identity mismatch still rejects the result.

### Upgrading to v1.2.0

This release removes several public options and types. Update callers before switching the GitHub tag.

- Call `prepareClashConverterSource(sourceText)` and handle preparation errors before calling the converter. Remove `unverifiedBehavior`, `UnverifiedClashSource`, `clashMarkers.unverified` and handling of `clash_source_all_unverified`. Only `markerPrefix` remains in the preparation options for deterministic tests.
- If you used the v1.1.0 routing audit, remove `auditClashRouting`, the `ClashRouting*` types, `routingSafety`, `routingPreset`, `protectedGroups`, `routingIssues` and handling of `clash_routing_unsafe`.
- If you read `ParsedSourceConnection.hysteria2Ports`, use `parseHysteria2PortSettings(line)?.ports` instead.
- Include `CLASH_RENDERER_VERSION` (now `16`), certificate options and template revision in cache keys.

### Fixed Clash processing

Every call returns `{ body, coverage }`. The core strips top-level `dns` by default and removes direct choices (`DIRECT`, named direct outbounds and references to 直连 or 🎯 全球直连) from four `select` groups: 🚀 节点选择, 🌍 国外媒体, 📲 电报信息 and 🐟 漏网之鱼. Names without icons work too. Remaining choices keep their order. A removed default moves to the first available proxy or group. If cleanup would leave an empty selector with no dynamic source, conversion fails with `clash_no_real_nodes`.

The 🎯 全球直连 group, other selectors, empty fallbacks and routing rules stay intact. The core never inserts `REJECT` rules. Structural and node identity errors still throw. The caller and template determine routing policy.

- Use `requireRoutingSurface: false` for standalone node lists.

### Link compatibility

- Use `subconverter-ng` 0.20.0 or a compatible converter for Sudoku and ShadowQUIC. If the caller filters input schemes, allow `sudoku://`, `shadowquic://` and `sq://` before calling `prepareClashConverterSource`.
- Sudoku accepts `sudoku://key@host:port` and Base64 or Base64URL JSON links. A fragment overrides the JSON `name` or `ps`. The core verifies the converted `key`.
- ShadowQUIC requires an explicit port, username and password. Both schemes map to `shadowquic`. The core verifies both credentials and honors explicit certificate verification settings.
- Hysteria2 accepts `ports` alongside `mport`, allows equivalent duplicates and strips empty placeholders on the temporary copy. It rejects conflicting, out-of-range or reversed values, supports `?auth=` when userinfo is omitted and prefers `hop_interval` over `hopInterval`.
- Hysteria2 query credentials with literal semicolons are escaped on the temporary copy. Converter-provided `ports` and `fingerprint` pass through untouched. The core restores or normalizes `hop-interval` (e.g. `15s-30s` to `15-30`) only when the converter outputs a valid `ports` list. Otherwise it preserves the original field or its absence. Bandwidth normalization is independent of port hopping and preserves valid rates such as `100Mbps`.
- For Hysteria2, blank `pinSHA256` and `fingerprint` placeholders are removed before conversion. As in subconverter-ng 0.20.0, a nonempty `pinSHA256` takes precedence over `fingerprint`. All nonempty values of the selected key must represent the same SHA-256 digest (64 hexadecimal digits, optionally colon-separated in byte pairs). Invalid or conflicting values stop preparation with `hysteria2_pin_invalid` or `hysteria2_pin_conflict`. A missing, malformed or changed pin in the converted YAML still fails verification with `clash_node_identity_mismatch`.
- Certificate verification keeps the converter's setting for positive skip requests by default. Explicit verification wins over conflicting flags, including VLESS Reality. The converter may still output `skip-cert-verify: true`. For trusted legacy sources only, `restoreInsecure: true` can re-enable restoration of an explicit positive skip flag. This weakens server authentication.

## Features

1. **Pre-conversion input preparation** (modifies temporary conversion copies only; never mutates stored source links or Base64 output)
   - **Hysteria2 multi-port normalization**: splits authority port ranges (e.g. `:20000-20100`) into first fixed port + `?mport=20000-20100`, defaults omitted ports to `:443` per the Hysteria2 URI specification, and rejects invalid or conflicting port ranges.
   - **Digit-only Clash temporary markers**: tags links with `_<15-digit>_<index>_` (ASCII-letter free) so ACL4SSR region/streaming/multiplier regexes never misclassify nodes.
2. **Clash YAML validation & parameter restoration**
   - Validates YAML syntax, structure, duplicate names, explicit non-blank remote servers, and group/provider references (preserving YAML anchors and aliases).
   - **Strips top-level `dns`** by default so Clash / Mihomo clients manage DNS natively while preserving external alias references.
   - Verifies per-node connection identity (protocol, normalized host/IPv6, port, credentials) and computes missing-line coverage.
   - **UDP compatibility** preserves the converter's `udp` field exactly for Hysteria, Hysteria2, TUIC, ShadowQUIC and Sudoku, including when the field is absent. For other protocols the core honors explicit `udp` / `udp-relay` values from source links. Only SS, SSR, VMess, VLESS, Trojan and AnyTLS get `udp: true` when both the link and converter omit it.
   - Reads certificate preferences from `insecure`, `allowInsecure`, `skip-cert-verify` and `skip_cert_verify` with explicit verification taking priority.
   - Restores advanced protocol parameters not handled by `subconverter-ng 0.20.0`: Hysteria2 `hop-interval`, Mihomo-safe `up`/`down` bandwidth, `ip-version`, and VLESS/Trojan `ech-opts`.
   - Removes temporary markers, cleans the four selectors listed above and validates partial-result references.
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
    "subconverter-clash-core": "github:cc032191/subconverter-clash-core#v1.2.0"
  }
}
```

## License

MIT
