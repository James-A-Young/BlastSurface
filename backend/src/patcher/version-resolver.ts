export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}

export interface VersionResolutionResult {
  minimalFixedVersion: string | null;
  isMajorBreakingUpgrade: boolean;
}

function parseSemverTuple(ver: string): [number, number, number] | null {
  const cleaned = ver.trim().replace(/^v/i, '').split('-')[0];
  const parts = cleaned.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length < 3 || parts.some((n) => Number.isNaN(n))) {
    return null;
  }
  return [parts[0], parts[1], parts[2]];
}

function compareSemver(a: string, b: string): number {
  const ta = parseSemverTuple(a);
  const tb = parseSemverTuple(b);
  if (!ta || !tb) {
    return a.localeCompare(b);
  }
  if (ta[0] !== tb[0]) return ta[0] - tb[0];
  if (ta[1] !== tb[1]) return ta[1] - tb[1];
  return ta[2] - tb[2];
}

/**
 * Determines the minimal non-vulnerable version from an OSV fix range that is >= currentVersion.
 */
export function resolveMinimalNonVulnerableVersion(
  currentVersion: string,
  osvEvents: OsvRangeEvent[]
): VersionResolutionResult {
  const fixedCandidates = osvEvents
    .map((ev) => ev.fixed)
    .filter((f): f is string => Boolean(f && f.trim().length > 0));

  if (fixedCandidates.length === 0) {
    return {
      minimalFixedVersion: null,
      isMajorBreakingUpgrade: false,
    };
  }

  const sorted = [...fixedCandidates].sort(compareSemver);
  const greaterThanCurrent = sorted.filter(
    (candidate) => compareSemver(candidate, currentVersion) > 0
  );

  const chosen = greaterThanCurrent[0] ?? sorted[sorted.length - 1];
  const curTuple = parseSemverTuple(currentVersion);
  const targetTuple = parseSemverTuple(chosen);

  const isMajorBreakingUpgrade = Boolean(
    curTuple && targetTuple && targetTuple[0] > curTuple[0] + 2
  );

  return {
    minimalFixedVersion: chosen,
    isMajorBreakingUpgrade,
  };
}
