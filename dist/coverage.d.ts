export interface ClashMissingSource {
    /** 1-based position among non-empty source lines. */
    index: number;
    name: string;
    reason?: string;
}
export interface ClashCoverage {
    total: number | null;
    missing: ClashMissingSource[];
}
export type ClashCoverageDecision = 'replace' | 'keep_complete' | 'keep_better_partial';
/**
 * Counts how many source lines are missing in a stored/produced coverage record.
 * Returns `null` when total coverage is unknown (e.g. external proxy-providers with no inline nodes).
 */
export declare function clashMissingCount(coverage: ClashCoverage | null | undefined): number | null;
/**
 * Decides whether a same-version Clash regeneration should overwrite an already-saved profile.
 * - Never allows a partial or unknown-coverage result to overwrite an existing complete profile.
 * - Never allows a worse partial result (more missing lines) to overwrite a better partial profile.
 * - Equal missing count or better result may overwrite.
 */
export declare function evaluateClashCoverageUpdate(existing: ClashCoverage | null | undefined, incoming: ClashCoverage | null | undefined): ClashCoverageDecision;
//# sourceMappingURL=coverage.d.ts.map