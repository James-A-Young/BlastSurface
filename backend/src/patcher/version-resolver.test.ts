import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { resolveMinimalNonVulnerableVersion } from './version-resolver.ts';

describe('OSV Minimal Non-Vulnerable Version Resolver Unit Tests', () => {
  it('picks the smallest fixed version greater than currentVersion', () => {
    const res = resolveMinimalNonVulnerableVersion('4.17.15', [
      { introduced: '0' },
      { fixed: '4.17.19' },
      { fixed: '4.17.21' },
      { fixed: '5.0.0' },
    ]);

    assert.equal(res.minimalFixedVersion, '4.17.19');
    assert.equal(res.isMajorBreakingUpgrade, false);
  });

  it('flags major multi-version jumps as complex/breaking upgrades', () => {
    const res = resolveMinimalNonVulnerableVersion('2.1.3', [
      { introduced: '0' },
      { fixed: '6.0.0' },
    ]);

    assert.equal(res.minimalFixedVersion, '6.0.0');
    assert.equal(res.isMajorBreakingUpgrade, true);
  });

  it('returns null minimalFixedVersion when OSV range has no fixed event', () => {
    const res = resolveMinimalNonVulnerableVersion('1.1.0', [
      { introduced: '0' },
      { last_affected: '1.1.0' },
    ]);

    assert.equal(res.minimalFixedVersion, null);
    assert.equal(res.isMajorBreakingUpgrade, false);
  });
});
