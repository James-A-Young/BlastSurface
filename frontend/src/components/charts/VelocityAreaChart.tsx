import React, { useMemo } from 'react';
import type { VelocityWeekPoint } from '../../../../packages/shared/src/index.ts';
import { EChartCanvas } from './EChartCanvas.tsx';

export const VelocityAreaChart: React.FC<{ data: VelocityWeekPoint[] }> = ({
  data,
}) => {
  const option = useMemo(() => {
    return {
      tooltip: {
        trigger: 'axis',
      },
      legend: {
        data: ['New Discovered CVEs', 'Patched / Resolved CVEs'],
        textStyle: { color: '#cbd5e1', fontSize: 11 },
        top: 0,
      },
      grid: {
        left: '3%',
        right: '4%',
        bottom: '3%',
        top: 34,
        containLabel: true,
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: data.map((d) => d.weekLabel),
        axisLabel: { color: '#cbd5e1', fontSize: 11 },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: '#cbd5e1', fontSize: 11 },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'New Discovered CVEs',
          type: 'line',
          stack: 'velocity',
          smooth: true,
          areaStyle: { opacity: 0.35 },
          itemStyle: { color: '#f43f5e' },
          data: data.map((d) => d.newDiscoveredCount),
        },
        {
          name: 'Patched / Resolved CVEs',
          type: 'line',
          stack: 'velocity',
          smooth: true,
          areaStyle: { opacity: 0.35 },
          itemStyle: { color: '#10b981' },
          data: data.map((d) => d.patchedResolvedCount),
        },
      ],
    };
  }, [data]);

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <div className="flex items-center justify-between mb-3">
        <div>
          <h3 className="text-sm font-bold text-white">
            Vulnerability Velocity (12-Week Rolling Stacked Area)
          </h3>
          <p className="text-xs text-slate-300">
            ISO 27001 / Cyber Essentials Plus audit trail: New Discovered vs.
            Automated Patched CVEs
          </p>
        </div>
      </div>

      <EChartCanvas option={option} height={270} />
    </div>
  );
};
