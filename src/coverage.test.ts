import { describe, expect, it } from 'vitest';
import { clashMissingCount, evaluateClashCoverageUpdate, type ClashCoverage } from './coverage.js';

describe('Clash coverage downgrade protection', () => {
  const complete: ClashCoverage = { total: 43, missing: [] };
  const betterPartial: ClashCoverage = { total: 43, missing: [{ index: 5, name: 'Node 5' }] };
  const equalPartial: ClashCoverage = { total: 43, missing: [{ index: 9, name: 'Node 9' }] };
  const worsePartial: ClashCoverage = {
    total: 43,
    missing: [
      { index: 1, name: 'Node 1' },
      { index: 2, name: 'Node 2' }
    ]
  };
  const unknown: ClashCoverage = { total: null, missing: [] };

  it('protects complete cached profile against partial or unknown results', () => {
    expect(clashMissingCount(null)).toBe(0);
    expect(clashMissingCount(complete)).toBe(0);
    expect(evaluateClashCoverageUpdate(complete, betterPartial)).toBe('keep_complete');
    expect(evaluateClashCoverageUpdate(null, betterPartial)).toBe('keep_complete');
    expect(evaluateClashCoverageUpdate(complete, unknown)).toBe('keep_complete');
    expect(evaluateClashCoverageUpdate(complete, complete)).toBe('replace');
  });

  it('protects better partial cached profile against worse partial or unknown results', () => {
    expect(evaluateClashCoverageUpdate(betterPartial, worsePartial)).toBe('keep_better_partial');
    expect(evaluateClashCoverageUpdate(betterPartial, unknown)).toBe('keep_better_partial');
  });

  it('allows equal partial, better partial, and complete upgrades', () => {
    expect(evaluateClashCoverageUpdate(betterPartial, equalPartial)).toBe('replace');
    expect(evaluateClashCoverageUpdate(worsePartial, betterPartial)).toBe('replace');
    expect(evaluateClashCoverageUpdate(worsePartial, complete)).toBe('replace');
    expect(evaluateClashCoverageUpdate(unknown, worsePartial)).toBe('replace');
  });
});
