import type { ClashCoverage, ClashMissingSource } from './coverage.js';
import { type SubconverterCoreErrorCode } from './errors.js';
import { type ParsedSourceConnection } from './source.js';
/**
 * Bump this version whenever core Clash rendering/post-processing semantics change
 * so both consumers automatically invalidate cached Clash profiles.
 */
export declare const CLASH_RENDERER_VERSION = 19;
export interface ClashMarkerEntry {
    /** 0-based index in the input line list. */
    lineIndex: number;
    /** 1-based position among node lines, including locally skipped nodes. */
    sourcePosition: number;
    marker: string;
    connection: ParsedSourceConnection;
    labeledName: string;
}
export interface SkippedClashSource extends ClashMissingSource {
    code: SubconverterCoreErrorCode;
    protocol: string;
    reason: string;
}
export interface ClashMarkers {
    prefix: string;
    /** Keyed by marker token (e.g. `_123456789012345_1_`). */
    entries: ReadonlyMap<string, ClashMarkerEntry>;
    /** Rejected input nodes keyed by zero-based physical line index. */
    skipped?: ReadonlyMap<number, SkippedClashSource>;
}
export interface PreparedClashSource {
    sourceText: string;
    clashMarkers: ClashMarkers | undefined;
}
export interface PrepareClashSourceOptions {
    /** Optional deterministic marker prefix (primarily for tests). */
    markerPrefix?: string;
}
export interface ProcessClashProfileOptions {
    /** Original raw source text before filtering or marking. Only empty input permits a notice-only profile. */
    sourceText: string;
    /** Markers produced by `prepareClashConverterSource`. */
    clashMarkers?: ClashMarkers;
    /** Remove the top-level `dns` section so clients manage DNS themselves. Defaults to `true`. */
    stripDns?: boolean;
    /**
     * Reorder top-level `proxies` to match the original source input order.
     * Useful when consumers want deterministic source ordering regardless of converter sorting.
     * Defaults to `false`.
     */
    preserveSourceOrder?: boolean;
    /**
     * Require at least one routing surface (`proxy-groups`, `rules`, or `rule-providers`).
     * Defaults to `true`.
     */
    requireRoutingSurface?: boolean;
    /**
     * Allow empty `proxies` when `sourceText` has no non-empty lines (e.g. notice-only collections).
     * Defaults to `false`.
     */
    allowEmptyNodes?: boolean;
    /** Require an explicit proxies array and report missing entries as a count mismatch. */
    requireDirectProxies?: boolean;
    /**
     * Optional upper bound on top-level `proxies` entries. Throws `clash_node_count_mismatch`
     * when exceeded.
     */
    maxDirectProxies?: number;
    /**
     * Optional hook invoked on the finalized top-level `proxies` and `proxy-groups` sections
     * (after marker removal, parameter restoration, DNS stripping, and selector cleanup) before
     * serializing the final YAML document once.
     */
    transformSections?: ClashSectionTransform;
    /** Maximum YAML aliases to expand. Defaults to `1000`. */
    maxAliasCount?: number;
}
export interface ClashTransformedSections {
    proxies?: Record<string, unknown>[];
    proxyGroups?: unknown[];
}
export type ClashSectionTransform = (sections: {
    proxies: Record<string, unknown>[];
    proxyGroups: unknown[];
}) => ClashTransformedSections | void;
export interface ClashConversionResult {
    body: string;
    coverage: ClashCoverage | null;
}
export declare function prepareClashConverterSource(sourceText: string, options?: PrepareClashSourceOptions): PreparedClashSource;
export declare function processClashProfile(converted: string, options: ProcessClashProfileOptions): ClashConversionResult;
