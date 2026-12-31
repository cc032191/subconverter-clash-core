# subconverter-clash-core

A zero-Node-dependency TypeScript core library for subscription share-link pre-processing and Clash / Mihomo YAML post-processing around `subconverter-ng` (and compatible `/sub` converters).

Compatible with both **Node.js** and **Cloudflare Workers** (uses only Web standard APIs + `yaml`).

## Upgrading to v1.1.0

Keep the original share links as `sourceText` for both calls. Send only the temporary copy to the converter. The caller supplies `convertToClash` and remains responsible for fetching and caching.

```ts
import { prepareClashConverterSource, processClashProfile } from 'subconverter-clash-core'

const prepared = prepareClashConverterSource(sourceText, { unverifiedBehavior: 'skip' })
const yaml = await convertToClash(prepared.sourceText)
const result = processClashProfile(yaml, {
  sourceText,
  clashMarkers: prepared.clashMarkers,
  routingSafety: 'audit',
  routingPreset: 'acl4ssr-online'
})
```

### Routing safety for complete Mihomo profiles

| `routingSafety` | Behavior |
| --- | --- |
| `off` (default) | Keeps the existing routing behavior and result shape. Use for node lists. |
| `audit` | Returns `routingIssues` without additional routing edits. Existing YAML, structure and identity checks still apply. |
| `strict` | Throws `SubconverterCoreError` with code `clash_routing_unsafe` and `details.routingIssues` on policy errors. Warnings are returned in `routingIssues`. Only the explicit preset below enables scoped routing repairs. |

Start with audit and review the template before enabling strict delivery. An issue has a `code`, `severity` and optional `target`, `path` and one-based `ruleNumber`. The core checks the final document after marker cleanup and `transformSections`. Apply any caller changes inside the hook. For separate validation of an already parsed final configuration, use `auditClashRouting(config, options)`. This helper does no repairs.

- Rule mode requires a nonempty rule list and a `MATCH` target. The audit follows catch-all targets and any additional exact names supplied through `protectedGroups: ['My proxy group']`. It checks all choices in nested groups, cycles, named direct exits, empty fallbacks and possible UDP fallthrough. It does not infer which individual domains or conditional policies should be proxied.
- Direct mode is rejected. Global mode reports `global_selection` because the client controls the active choice. Verify the GLOBAL selector on the device. Strict mode rejects unsupported sub-rule dispatch. Provider contents that vary at runtime produce a `dynamic_provider` warning and require a safe empty fallback and UDP path.
- Keep `requireRoutingSurface: false` and routing safety off for a pure node list. Intentionally empty, notice-only inputs with `allowEmptyNodes: true` skip routing checks. For full profiles, `requireRoutingSurface: false` alone does not turn off strict policy checks.
- The policy covers traffic entering Mihomo under the evaluated rules. System DNS, TUN capture, IPv6, client overrides and traffic while the client is stopped must be checked on the device.

### Optional ACL4SSR Online policy

Use `routingPreset: 'acl4ssr-online'` only with the maintained [ACL4SSR_Online.ini](https://github.com/ACL4SSR/ACL4SSR/blob/master/Clash/config/ACL4SSR_Online.ini) template. The library never fetches or forks it. Missing protected groups, missing routes to the protected services or an unexpected default policy produce `template_mismatch`. Ensure the converter actually fetched the rulesets.

In strict mode the preset protects 🚀 节点选择, ♻️ 自动选择, 🌍 国外媒体, 📲 电报信息 and 🐟 漏网之鱼. It detaches explicit DIRECT, COMPATIBLE and 🎯 全球直连 choices from those groups and sets unsafe dynamic empty fallbacks to REJECT. Other unsafe nested exits fail validation. Local and domestic rules, ad blocking, Microsoft, Apple and Google FCM keep the template's choices.

If a protected route can skip UDP and a later rule could send it direct, the preset adds a REJECT with the same matching condition immediately after that route. This also covers a final MATCH that could otherwise fall off the end. Existing safe guards are reused. A profile with a UDP-disabled node can therefore contain more rules. See [Mihomo rule matching](https://wiki.metacubex.one/config/rules/) and [empty group fallback](https://wiki.metacubex.one/config/proxy-groups/#empty-fallback).

Include `CLASH_RENDERER_VERSION` (now `7`), the effective policy, protected group names, certificate options and template revision in cache keys. On a strict failure, never publish the rejected profile. Only reuse an authorized cached result validated for the same source and policy. Keep the previous cache until replacement succeeds.

### Link compatibility

- Use `subconverter-ng` 0.20.0 or a compatible converter for Sudoku and ShadowQUIC. If the caller filters input schemes, allow `sudoku://`, `shadowquic://` and `sq://` before calling `prepareClashConverterSource`.
- Sudoku accepts `sudoku://key@host:port` and Base64 or Base64URL JSON links. A fragment overrides the JSON `name` or `ps`. The core verifies the converted `key`.
- ShadowQUIC requires an explicit port, username and password. Both schemes map to `shadowquic`. The core verifies both credentials and honors explicit certificate verification settings.
- Hysteria2 accepts `ports` alongside `mport` (allowing identical duplicates and ignoring empty placeholders while still rejecting conflicting, out-of-range, or reversed values), supports `?auth=` fallback when userinfo is omitted, prefers upstream `hop_interval` over `hopInterval`, and skips invalid port lines cleanly in `unverifiedBehavior: 'skip'` mode.
- Hysteria2 query credentials with literal semicolons are escaped on the temporary copy. Valid slash lists and integer rates such as `100Mbps` keep their spelling. Unsupported formats such as `15s-30s`, `10mbps` and `1.5 Gbps` are normalized. Distinct valid SHA-256 pins fail identity verification.
- Certificate verification now keeps the converter's setting for positive skip requests by default. Explicit verification wins over conflicting flags, including VLESS Reality. A converter-provided `skip-cert-verify: true` remains possible and is reported by the routing audit. For trusted legacy sources only, `restoreInsecure: true` can re-enable restoration of an explicit positive skip flag. This weakens server authentication.

## Features

1. **Pre-conversion input preparation** (modifies temporary conversion copies only; never mutates stored source links or Base64 output)
   - **Hysteria2 multi-port normalization**: splits authority port ranges (e.g. `:20000-20100`) into first fixed port + `?mport=20000-20100`, defaults omitted ports to `:443` per the Hysteria2 URI specification, and rejects invalid or conflicting port ranges.
   - **Digit-only Clash temporary markers**: tags links with `_<15-digit>_<index>_` (ASCII-letter free) so ACL4SSR region/streaming/multiplier regexes never misclassify nodes.
2. **Clash YAML validation & parameter restoration**
   - Validates YAML syntax, structure, duplicate names, explicit non-blank remote servers, and group/provider references (preserving YAML anchors and aliases).
   - **Strips top-level `dns`** by default so Clash / Mihomo clients manage DNS natively while preserving external alias references.
   - Verifies per-node connection identity (protocol, normalized host/IPv6, port, credentials) and computes missing-line coverage.
   - **UDP compatibility for `subconverter-ng >= 0.18`**: honors explicit `udp` / `udp-relay` values from source links and fills `udp: true` when omitted by both the link and converter for `ss`, `ssr`, `vmess`, `vless`, `trojan`, and `anytls`.
   - Reads certificate preferences from `insecure`, `allowInsecure`, `skip-cert-verify` and `skip_cert_verify` with explicit verification taking priority.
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
    "subconverter-clash-core": "github:cc032191/subconverter-clash-core#v1.1.0"
  }
}
```

## License

MIT
