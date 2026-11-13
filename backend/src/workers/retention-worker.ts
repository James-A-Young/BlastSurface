import type { BlastSurfaceStore } from '../db/store.ts';

export interface RetentionCleanupResult {
  purgedFindingsCount: number;
  purgedFindingIds: string[];
  purgedCommentsCount: number;
  evaluatedAt: string;
}

/**
 * Post-Fix Data Retention Janitor Worker.
 * Clears down resolved (`PATCHED`) vulnerability findings and associated comments
 * when `resolvedAt` is older than `product.retentionMonthsAfterFix` months.
 */
export class RetentionJanitorWorker {
  private readonly store: BlastSurfaceStore;

  constructor(storeInstance: BlastSurfaceStore) {
    this.store = storeInstance;
  }

  public purgeExpiredPatchedFindings(
    nowDate: Date = new Date()
  ): RetentionCleanupResult {
    const purgedFindingIds: string[] = [];
    let purgedCommentsCount = 0;
    const msPerMonth = 30 * 24 * 60 * 60 * 1000;

    for (const [id, finding] of this.store.findings.entries()) {
      if (finding.status !== 'PATCHED' || !finding.resolvedAt) {
        continue;
      }

      const repo = this.store.repositories.get(finding.repositoryId);
      const product = repo ? this.store.products.get(repo.productId) : null;
      const retentionMonths = product?.retentionMonthsAfterFix ?? 6;
      const cutoffTime = nowDate.getTime() - retentionMonths * msPerMonth;

      if (finding.resolvedAt.getTime() <= cutoffTime) {
        this.store.findings.delete(id);
        purgedFindingIds.push(id);

        for (const [cid, comment] of this.store.comments.entries()) {
          if (comment.findingId === id) {
            this.store.comments.delete(cid);
            purgedCommentsCount++;
          }
        }
      }
    }

    return {
      purgedFindingsCount: purgedFindingIds.length,
      purgedFindingIds,
      purgedCommentsCount,
      evaluatedAt: nowDate.toISOString(),
    };
  }
}
