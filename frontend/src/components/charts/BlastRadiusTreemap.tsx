import React, { useMemo } from 'react';
import type { BlastRadiusNode } from '../../../../packages/shared/src/index.ts';
import { EChartCanvas } from './EChartCanvas.tsx';

const SEVERITY_COLORS: Record<BlastRadiusNode['severity'], string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
};

export const BlastRadiusTreemap: React.FC<{ data: BlastRadiusNode[] }> = ({
  data,
}) => {
  const option = useMemo(() => {
    return {
      tooltip: {
        formatter: (info: { data?: BlastRadiusNode & { name: string } }) => {
          const node = info.data;
          if (!node) return '';
          return [
            `<div style="font-weight:700;margin-bottom:4px;">${node.packageName}@${node.version}</div>`,
            `<div>Cross-Repo Blast Radius: <b>${node.dependentRepoCount} repo(s)</b> across <b>${node.dependentProductCount} product(s)</b></div>`,
            `<div>Products: ${node.productNames.join(', ')}</div>`,
            `<div>Max Risk Score: <b>${node.maxRiskScore.toFixed(2)}</b> (${node.severity})</div>`,
            `<div>CISA KEV: <b>${node.inCisaKev ? 'YES (Wild Exploited)' : 'No'}</b></div>`,
            `<div>CVEs: ${node.cveIds.join(', ') || 'None'}</div>`,
          ].join('');
        },
      },
      series: [
        {
          name: 'Package Blast Radius',
          type: 'treemap',
          roam: false,
          breadcrumb: { show: false },
          itemStyle: {
            borderColor: '#0f172a',
            borderWidth: 2,
            gapWidth: 2,
          },
          label: {
            show: true,
            formatter: '{b}',
            color: '#f8fafc',
            fontWeight: 'bold',
            fontSize: 12,
          },
          data: data.map((node) => ({
            ...node,
            name: `${node.packageName}@${node.version}\n(${node.dependentRepoCount} repos | Risk ${node.maxRiskScore.toFixed(1)})`,
            value: Math.max(1, node.dependentRepoCount * 10 + node.maxRiskScore),
            itemStyle: {
              color: SEVERITY_COLORS[node.severity],
            },
          })),
        },
      ],
    };
  }, [data]);

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <div className="flex items-center justify-between mb-3">
        <div>
          <h3 className="text-sm font-bold text-white">
            Package Blast Radius (Treemap)
          </h3>
          <p className="text-xs text-slate-300">
            Sized by cross-repo dependency count, color-coded by maximum
            vulnerability severity
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="px-2 py-0.5 rounded bg-red-950 text-red-200 border border-red-500/50 font-bold">
            Critical
          </span>
          <span className="px-2 py-0.5 rounded bg-amber-950 text-amber-200 border border-amber-500/50 font-bold">
            High
          </span>
          <span className="px-2 py-0.5 rounded bg-yellow-950 text-yellow-200 border border-yellow-500/50 font-bold">
            Medium
          </span>
        </div>
      </div>

      <EChartCanvas
        option={option}
        height={270}
        fallbackRender={
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 pt-2">
            {data.map((node) => (
              <div
                key={node.packageId}
                className="p-3 rounded-lg border border-slate-700/80"
                style={{
                  backgroundColor: `${SEVERITY_COLORS[node.severity]}22`,
                  borderColor: SEVERITY_COLORS[node.severity],
                }}
              >
                <div className="font-mono text-xs font-bold text-white">
                  {node.packageName}@{node.version}
                </div>
                <div className="text-xs text-slate-300 mt-1">
                  {node.dependentRepoCount} repos ({node.dependentProductCount}{' '}
                  products)
                </div>
                <div className="text-xs font-semibold mt-1 text-slate-100">
                  Max Risk: {node.maxRiskScore.toFixed(2)} ({node.severity})
                </div>
              </div>
            ))}
          </div>
        }
      />
    </div>
  );
};
