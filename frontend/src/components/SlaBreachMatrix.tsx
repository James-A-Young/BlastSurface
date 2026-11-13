import React, { useState } from 'react';
import type { SlaBreachItem } from '../../../packages/shared/src/index.ts';

export const SlaBreachMatrix: React.FC<{
  items: SlaBreachItem[];
  onSelectFinding: (findingId: string) => void;
}> = ({ items, onSelectFinding }) => {
  const [filterBreachedOnly, setFilterBreachedOnly] = useState(false);

  const visibleItems = filterBreachedOnly
    ? items.filter((i) => i.isBreached)
    : items;

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
        <div>
          <h3 className="text-sm font-bold text-white">
            SLA Breach Matrix & Automated Remediation Tracker
          </h3>
          <p className="text-xs text-slate-300">
            SLA Policy: Critical = 14 Days | High = 30 Days • Click any finding
            to inspect Copilot True-Risk, Waivers, Comments, or PR/Issue
          </p>
        </div>
        <label className="inline-flex items-center gap-2 text-xs text-slate-200 font-medium cursor-pointer">
          <input
            type="checkbox"
            checked={filterBreachedOnly}
            onChange={(e) => setFilterBreachedOnly(e.target.checked)}
            className="rounded border-slate-700 bg-slate-950 text-indigo-500"
          />
          Show SLA Breaches Only ({items.filter((i) => i.isBreached).length})
        </label>
      </div>

      <div className="overflow-x-auto no-scrollbar">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-700 text-slate-200 font-bold uppercase tracking-wider">
              <th className="py-2.5 px-3">CVE / Severity</th>
              <th className="py-2.5 px-3">Product & Repository</th>
              <th className="py-2.5 px-3">Package & Fix</th>
              <th className="py-2.5 px-3">Risk Score</th>
              <th className="py-2.5 px-3">EPSS / KEV</th>
              <th className="py-2.5 px-3">SLA Status</th>
              <th className="py-2.5 px-3">Automated Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {visibleItems.map((item) => (
              <tr
                key={item.findingId}
                onClick={() => onSelectFinding(item.findingId)}
                className={`cursor-pointer transition hover:bg-slate-800/60 ${
                  item.isBreached ? 'bg-red-950/20' : ''
                }`}
              >
                <td className="py-2.5 px-3 font-mono font-semibold">
                  <div className="flex items-center gap-2">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        item.severity === 'CRITICAL'
                          ? 'bg-red-950 text-red-200 border border-red-500/50'
                          : 'bg-amber-950 text-amber-200 border border-amber-500/50'
                      }`}
                    >
                      {item.severity}
                    </span>
                    <span className="text-white font-bold">{item.cveId}</span>
                  </div>
                </td>
                <td className="py-2.5 px-3">
                  <div className="font-bold text-indigo-200">
                    {item.productName}
                  </div>
                  <div className="font-mono text-[11px] text-slate-300">
                    {item.repositoryFullName}
                  </div>
                </td>
                <td className="py-2.5 px-3 font-mono">
                  <span className="text-slate-100">
                    {item.packageName}@{item.packageVersion}
                  </span>
                  {item.fixedVersion ? (
                    <span className="ml-1.5 text-emerald-300 font-semibold">
                      → {item.fixedVersion}
                    </span>
                  ) : (
                    <span className="ml-1.5 text-amber-200 font-semibold">
                      (No Auto-Fix)
                    </span>
                  )}
                </td>
                <td className="py-2.5 px-3">
                  <span
                    className={`font-mono font-extrabold text-sm ${
                      item.riskScore >= 7.0
                        ? 'text-red-300'
                        : 'text-amber-200'
                    }`}
                  >
                    {item.riskScore.toFixed(2)}
                  </span>
                </td>
                <td className="py-2.5 px-3">
                  <div className="text-slate-100 font-mono font-medium">
                    EPSS {(item.epssProbability * 100).toFixed(1)}%
                  </div>
                  {item.inCisaKev && (
                    <span className="inline-block mt-0.5 px-1.5 py-0.2 rounded bg-red-950 text-red-200 border border-red-500/60 text-[10px] font-bold">
                      CISA KEV
                    </span>
                  )}
                </td>
                <td className="py-2.5 px-3">
                  {item.isBreached ? (
                    <span className="px-2 py-1 rounded bg-red-950 text-red-200 border border-red-500/50 font-bold">
                      BREACHED (+{item.daysOverdue}d overdue • {item.daysOpen}d
                      open)
                    </span>
                  ) : (
                    <span className="px-2 py-1 rounded bg-emerald-950 text-emerald-200 border border-emerald-500/40 font-semibold">
                      Within SLA ({Math.abs(item.daysOverdue)}d remaining)
                    </span>
                  )}
                </td>
                <td className="py-2.5 px-3">
                  {item.remediationPrUrl ? (
                    <span className="px-2 py-1 rounded bg-indigo-950 text-indigo-100 border border-indigo-400/50 font-mono font-semibold">
                      PR Opened (security-patch-automated)
                    </span>
                  ) : item.remediationIssueUrl ? (
                    <span className="px-2 py-1 rounded bg-amber-950 text-amber-200 border border-amber-500/50 font-mono font-semibold">
                      Issue Opened (@copilot assigned)
                    </span>
                  ) : (
                    <span className="text-slate-300 font-medium">Monitoring (Below 7.0)</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
