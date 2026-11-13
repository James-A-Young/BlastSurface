import React from 'react';
import type { CveProductExposure } from '../../../packages/shared/src/index.ts';

export const CveExplorerView: React.FC<{
  cves: CveProductExposure[];
  onSelectFinding: (findingId: string) => void;
}> = ({ cves, onSelectFinding }) => {
  return (
    <div className="space-y-4">
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
        <h3 className="text-sm font-bold text-white">
          CVE-First View — Affected Products, Customers & Repositories
        </h3>
        <p className="text-xs text-slate-300 mt-0.5">
          Pivots every enriched CVE across affected Products (groups of
          repositories) and Customer Environment deployments (with contextual
          customer risk scores).
        </p>
      </div>

      {cves.map((cve) => (
        <div
          key={cve.cveId}
          className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-3"
        >
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-mono text-base font-bold text-white">
                  {cve.cveId}
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-100 font-mono text-xs border border-slate-700">
                  CVSS {cve.cvssBaseScore.toFixed(1)}
                </span>
                <span className="px-2 py-0.5 rounded bg-indigo-950 text-indigo-200 border border-indigo-400/50 font-mono text-xs">
                  EPSS {(cve.epssProbability * 100).toFixed(1)}% (
                  {(cve.epssPercentile * 100).toFixed(1)}th pct)
                </span>
                {cve.inCisaKev && (
                  <span className="px-2 py-0.5 rounded bg-red-950 text-red-200 border border-red-500/60 text-xs font-bold">
                    CISA KEV ({cve.kevDateAdded})
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-200 mt-1">{cve.summary}</p>
            </div>
            <div className="text-right text-xs text-slate-300">
              Impacts{' '}
              <b className="text-white">{cve.affectedProducts.length}</b>{' '}
              Product(s)
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {cve.affectedProducts.map((prod) => (
              <div
                key={prod.productId}
                className="bg-slate-950/80 border border-slate-800/90 rounded-lg p-3 space-y-2.5"
              >
                <div className="flex items-center justify-between">
                  <div>
                    <span className="text-xs uppercase tracking-wider text-indigo-200 font-bold">
                      Product Rollup
                    </span>
                    <h4 className="text-sm font-bold text-white">
                      {prod.productName}
                    </h4>
                  </div>
                  <div className="text-right">
                    <span className="text-[11px] text-slate-300 block">
                      Product Max Risk
                    </span>
                    <span
                      className={`font-mono font-extrabold text-sm ${
                        prod.productMaxRiskScore >= 7.0
                          ? 'text-red-300'
                          : 'text-amber-200'
                      }`}
                    >
                      {prod.productMaxRiskScore.toFixed(2)}
                    </span>
                  </div>
                </div>

                {/* Impacted Customer Deployments for this Product */}
                <div>
                  <div className="text-[11px] font-bold text-slate-200 mb-1">
                    Impacted Customers & Environments:
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {prod.affectedCustomers.map((cust, i) => (
                      <span
                        key={`${cust.customerId}-${cust.environment}-${i}`}
                        className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-[11px] text-slate-100"
                      >
                        <b>{cust.customerName}</b> • {cust.environment} (
                        <span className="font-mono text-indigo-200">
                          {cust.trackingRef}
                        </span>
                        ) → Risk{' '}
                        <b
                          className={
                            cust.customerRiskScore >= 7.0
                              ? 'text-red-300 font-bold'
                              : 'text-emerald-300 font-bold'
                          }
                        >
                          {cust.customerRiskScore.toFixed(2)}
                        </b>
                      </span>
                    ))}
                  </div>
                </div>

                {/* Underlying Repositories inside this Product */}
                <div>
                  <div className="text-[11px] font-bold text-slate-200 mb-1">
                    Underlying Product Repositories:
                  </div>
                  <div className="space-y-1.5">
                    {prod.repositories.map((repo) => (
                      <div
                        key={repo.findingId}
                        onClick={() => onSelectFinding(repo.findingId)}
                        className="flex items-center justify-between p-2 rounded bg-slate-900 hover:bg-slate-800/80 border border-slate-800 cursor-pointer text-xs"
                      >
                        <div>
                          <span className="font-mono text-slate-100 font-semibold">
                            {repo.repoFullName}
                          </span>
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-800 text-slate-200 font-mono text-[10px] border border-slate-700">
                            ref: {repo.gitRef}
                          </span>
                          <div className="text-[11px] text-slate-300 font-mono mt-0.5">
                            {repo.packageName}@{repo.currentVersion}{' '}
                            {repo.fixedVersion
                              ? `→ fix ${repo.fixedVersion}`
                              : '(No Auto-Fix)'}
                          </div>
                        </div>
                        <div className="text-right">
                          <div className="font-mono font-bold text-slate-100">
                            Score {repo.riskScore.toFixed(2)}
                          </div>
                          <div className="text-[10px] text-indigo-200 font-semibold">
                            {repo.status}
                            {repo.copilotEvaluated ? ' • Copilot Verified' : ''}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
};
