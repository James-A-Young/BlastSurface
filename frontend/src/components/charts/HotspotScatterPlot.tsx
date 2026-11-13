import React, { useMemo, useState } from 'react';
import type { HotspotPoint } from '../../../../packages/shared/src/index.ts';
import { EChartCanvas } from './EChartCanvas.tsx';

export const HotspotScatterPlot: React.FC<{
  productHotspots: HotspotPoint[];
  repositoryHotspots: HotspotPoint[];
}> = ({ productHotspots, repositoryHotspots }) => {
  const [granularity, setGranularity] = useState<'PRODUCT' | 'REPOSITORY'>(
    'PRODUCT'
  );

  const activePoints =
    granularity === 'PRODUCT' ? productHotspots : repositoryHotspots;

  const option = useMemo(() => {
    return {
      tooltip: {
        formatter: (params: { data: [number, number, number, HotspotPoint] }) => {
          const pt = params.data[3];
          return [
            `<div style="font-weight:700;margin-bottom:4px;">${pt.name} (${pt.entityType})</div>`,
            `<div>Product: <b>${pt.productName}</b></div>`,
            `<div>Days Since Scan/Commit: <b>${pt.daysSinceLastScanOrCommit}d</b></div>`,
            `<div>Risk Density: <b>${pt.riskDensity.toFixed(3)}</b></div>`,
            `<div>Total Dependencies: <b>${pt.totalDependencies}</b></div>`,
            `<div>Max Risk Score: <b>${pt.maxRiskScore.toFixed(2)}</b> (${pt.criticalFindingCount} critical)</div>`,
          ].join('');
        },
      },
      grid: {
        left: '4%',
        right: '6%',
        bottom: '8%',
        top: 24,
        containLabel: true,
      },
      xAxis: {
        name: 'Days Since Scan / Commit',
        nameLocation: 'middle',
        nameGap: 25,
        type: 'value',
        axisLabel: { color: '#cbd5e1' },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      yAxis: {
        name: 'Risk Density',
        type: 'value',
        axisLabel: { color: '#cbd5e1' },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'Hotspots',
          type: 'scatter',
          symbolSize: (val: [number, number, number]) =>
            Math.max(16, Math.min(54, Math.sqrt(val[2]) * 4.5)),
          data: activePoints.map((pt) => [
            pt.daysSinceLastScanOrCommit,
            pt.riskDensity,
            pt.totalDependencies,
            pt,
          ]),
          label: {
            show: true,
            formatter: (param: { data: [number, number, number, HotspotPoint] }) =>
              param.data[3].name,
            position: 'top',
            color: '#f8fafc',
            fontWeight: 'bold',
            fontSize: 11,
          },
          itemStyle: {
            color: (param: { data: [number, number, number, HotspotPoint] }) =>
              param.data[3].maxRiskScore >= 7.0 ? '#ef4444' : '#6366f1',
            shadowBlur: 10,
            shadowColor: 'rgba(239, 68, 68, 0.35)',
          },
        },
      ],
    };
  }, [activePoints]);

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <div className="flex items-center justify-between mb-3">
        <div>
          <h3 className="text-sm font-bold text-white">
            {granularity === 'PRODUCT'
              ? 'Product Rollup Hotspots (Scatter Plot)'
              : 'Repository Hotspots (Scatter Plot)'}
          </h3>
          <p className="text-xs text-slate-300">
            X: Days since scan/commit | Y: Risk Density (Sum Active Scores /
            Total Deps) | Bubble: Total Dependencies
          </p>
        </div>
        <div className="inline-flex rounded-lg bg-slate-950 p-1 border border-slate-800 text-xs">
          <button
            type="button"
            onClick={() => setGranularity('PRODUCT')}
            className={`px-2.5 py-1 rounded-md font-bold transition ${
              granularity === 'PRODUCT'
                ? 'bg-indigo-600 text-white'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Product Rollup
          </button>
          <button
            type="button"
            onClick={() => setGranularity('REPOSITORY')}
            className={`px-2.5 py-1 rounded-md font-bold transition ${
              granularity === 'REPOSITORY'
                ? 'bg-indigo-600 text-white'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Repositories
          </button>
        </div>
      </div>

      <EChartCanvas option={option} height={260} />
    </div>
  );
};
