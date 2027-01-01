# subconverter-clash-core

A zero-Node-dependency TypeScript core library for subscription share-link pre-processing and Clash / Mihomo YAML post-processing around `subconverter-ng` (and compatible `/sub` converters).

Compatible with both **Node.js** and **Cloudflare Workers** (uses only Web standard APIs + `yaml`).

## Saving node lists and generating Clash

See [Bot 与 SubHub 对接说明](./INTEGRATION.md) for the upgrade checklist. Switch the save and conversion paths together. Building stored nodes from `clashMarkers.entries` would silently lose skipped links.

```ts
import {
  parseNodeSourceForStorage, prepareClashConverterSource, processClashProfile
} from 'subconverter-clash-core'

// On save, pass decoded text and persist all rows, including their original data.
const rows = parseNodeSourceForStorage(decodedText)

// On Clash generation, read the stored rows in their original order.
const sourceText = rows.map(row => row.data).join('\n')
const prepared = prepareClashConverterSource(sourceText)
const yaml = await convertToClash(prepared.sourceText)
const result = processClashProfile(yaml, {
  sourceText,
  clashMarkers: prepared.clashMarkers
})
```

### Storage

`parseNodeSourceForStorage` accepts decoded text with one link per line. It ignores blank lines and whole-line `#` comments. Each row has `data` (the trimmed original link), a normalized `type`, a best-effort `name`, a zero-based `lineIndex` and a one-based `sourcePosition`. It preserves order and duplicates. Keep the original input separately if the editor needs whitespace or comments.

An empty list, a malformed scheme, missing connection information, a web URL, a local control type or detected concatenated links cause `clash_source_node_invalid`. The caller should keep the last saved list on a format error. Unknown protocols and unverified credentials, ports and pins may be stored. This check makes no network requests. Use the stored links for Base64 delivery.

### Clash generation

The caller handles network access and caching. Send only `prepared.sourceText` to the converter. Pass the **original** `sourceText` and the same `clashMarkers` to `processClashProfile`. Keep links and marker objects out of logs.

- A link that still cannot be verified after supported repairs is omitted from the temporary copy. `clashMarkers.skipped` is an optional map keyed by zero-based line index. Each value has `index`, `name`, `code`, `protocol` and `reason`. No mode selection is required.
- If all node lines are unusable, preparation throws the first specific `SubconverterCoreError` before calling the converter. `details.sourceIndex` counts physical lines from zero and `details.nodeIndex` counts nodes from one. Blank input remains available to callers rendering notice-only profiles.
- `coverage.missing` combines local skips and converter omissions in original node order. Local skips include a reason. Marker, identity, certificate pin and YAML validation failures in the returned profile still reject the whole result.

### Upgrading to v2.0.0

- Request standard Clash output with a top-level `proxies` list. Omit `provider=true` on both primary and fallback converters. The core rejects any top-level `proxy-providers` key, including mixed profiles, and provider group references with `clash_structure_invalid`. Routing lists in `rule-providers` remain supported.
- Remove `restoreInsecure` and imports of `preserveClashAliases`. The core processes plain YAML values. For subscription notices, use `transformSections` with independent list copies or update the final groups at delivery time. Keep personal notices out of shared cache entries.
- Merges are resolved on input. The output may change formatting, comments and anchor names. Invalid references, cycles, excessive aliases and ambiguous literal `<<` keys raise `clash_yaml_invalid`. Remove handlers for `clash_alias_error` and `clash_dns_strip_failed`. Keep the existing cache decision helper for historical records with unknown totals.

### Migrating older callers

Update both call sites before switching the GitHub tag.

- Call `prepareClashConverterSource(sourceText)` and handle preparation errors before calling the converter. Remove `unverifiedBehavior`, `UnverifiedClashSource`, `clashMarkers.unverified` and handling of `clash_source_all_unverified`. Only `markerPrefix` remains in the preparation options for deterministic tests.
- If you used the v1.1.0 routing audit, remove `auditClashRouting`, the `ClashRouting*` types, `routingSafety`, `routingPreset`, `protectedGroups`, `routingIssues` and handling of `clash_routing_unsafe`.
- If you read `ParsedSourceConnection.hysteria2Ports`, use `parseHysteria2PortSettings(line)?.ports` instead.
- Include `CLASH_RENDERER_VERSION` (now `19`), conversion settings and template revision in cache keys.

### Fixed Clash processing

Every call returns `{ body, coverage }`. The core strips top-level `dns` by default and removes direct choices (`DIRECT`, named direct outbounds and references to 直连 or 🎯 全球直连) from four `select` groups: 🚀 节点选择, 🌍 国外媒体, 📲 电报信息 and 🐟 漏网之鱼. Names without icons work too. Remaining choices keep their order. A removed default moves to the first available proxy or group. If cleanup would leave an empty selector with no dynamic source, conversion fails with `clash_no_real_nodes`.

The 🎯 全球直连 group, other selectors, empty fallbacks and routing rules stay intact. The core never inserts `REJECT` rules. Structural and node identity errors still throw. The caller and template determine routing policy.

- Use `requireRoutingSurface: false` for standalone node lists.

### Link compatibility

- Use `subconverter-ng` 0.20.0 or a compatible converter for Sudoku and ShadowQUIC. If the caller filters input schemes, allow `sudoku://`, `shadowquic://` and `sq://` before calling `prepareClashConverterSource`.
- Sudoku accepts `sudoku://key@host:port` and Base64 or Base64URL JSON links. A fragment overrides the JSON `name` or `ps`. The core verifies the converted `key`.
- ShadowQUIC requires an explicit port, username and password. Both schemes map to `shadowquic`. The core verifies both credentials and honors explicit certificate verification settings.
- Hysteria2 accepts `ports` alongside `mport`, allows equivalent duplicates and removes empty placeholders and a single trailing comma from query port lists on the temporary copy. Conflicting, out-of-range or reversed values skip that node. It supports `?auth=` when userinfo is omitted and prefers `hop_interval` over `hopInterval`.
- Hysteria2 query credentials with literal semicolons are escaped on the temporary copy. Converter-provided `ports` and `fingerprint` pass through untouched. The core restores or normalizes `hop-interval` (e.g. `15s-30s` to `15-30`) only when the converter outputs a valid `ports` list. Otherwise it preserves the original field or its absence. Bandwidth normalization is independent of port hopping and preserves valid rates such as `100Mbps`.
- For Hysteria2, blank `pinSHA256` and `fingerprint` placeholders are removed before conversion. As in subconverter-ng 0.20.0, a nonempty `pinSHA256` takes precedence over `fingerprint`. All nonempty values of the selected key must represent the same SHA-256 digest (64 hexadecimal digits, optionally colon-separated in byte pairs). Invalid or conflicting values skip that node with `hysteria2_pin_invalid` or `hysteria2_pin_conflict`. A missing, malformed or changed pin in the converted YAML still fails verification with `clash_node_identity_mismatch`.
- The core never turns on `skip-cert-verify`. It retains a converter-supplied `true` unless the link explicitly requires verification. Explicit verification wins over conflicting flags, including VLESS Reality.

## Features

1. **Pre-conversion input preparation** (modifies temporary conversion copies only; never mutates stored source links or Base64 output)
   - **Hysteria2 multi-port normalization**: splits authority port ranges (e.g. `:20000-20100`) into first fixed port + `?mport=20000-20100`, defaults omitted ports to `:443` per the Hysteria2 URI specification, and rejects invalid or conflicting port ranges.
   - **Digit-only Clash temporary markers**: tags links with `_<15-digit>_<index>_` (ASCII-letter free) so ACL4SSR region/streaming/multiplier regexes never misclassify nodes.
2. **Clash YAML validation & parameter restoration**
   - Validates YAML syntax, structure, duplicate names, explicit non-blank remote servers and group references.
   - **Strips top-level `dns`** by default, including inherited DNS. Values shared with other sections are preserved.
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
    "subconverter-clash-core": "github:cc032191/subconverter-clash-core#v2.0.0"
  }
}
```

## License

MIT
