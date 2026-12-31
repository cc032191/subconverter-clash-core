export interface ClashMissingSource {
  /** 1-based position among node lines, including locally skipped nodes. */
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
export function clashMissingCount(coverage: ClashCoverage | null | undefined): number | null {
  if (!coverage) return 0;
  if (coverage.total === null) return null;
  return coverage.missing.length;
}

/**
 * Decides whether a same-version Clash regeneration should overwrite an already-saved profile.
 * - Never allows a partial or unknown-coverage result to overwrite an existing complete profile.
 * - Never allows a worse partial result (more missing lines) to overwrite a better partial profile.
 * - Equal missing count or better result may overwrite.
 */
export function evaluateClashCoverageUpdate(
  existing: ClashCoverage | null | undefined,
  incoming: ClashCoverage | null | undefined
): ClashCoverageDecision {
  const existingMissing = clashMissingCount(existing);
  const incomingMissing = clashMissingCount(incoming);

  // Existing is complete (0 missing): protect against any degraded or unknown incoming result.
  if (existingMissing === 0) {
    if (incomingMissing === null || incomingMissing > 0) {
      return 'keep_complete';
    }
    return 'replace';
  }

  // Existing is a known partial result: protect against worse partial or unknown incoming result.
  if (existingMissing !== null) {
    if (incomingMissing === null || incomingMissing > existingMissing) {
      return 'keep_better_partial';
    }
    return 'replace';
  }

  // Existing coverage was unknown; allow replacement.
  return 'replace';
}
