import React, { useEffect, useRef } from 'react';

interface EChartsInstanceLike {
  setOption(option: Record<string, unknown>, notMerge?: boolean): void;
  resize(): void;
  dispose(): void;
}

declare global {
  interface Window {
    echarts?: {
      init(dom: HTMLElement, theme?: string): EChartsInstanceLike;
    };
  }
}

export interface EChartCanvasProps {
  option: Record<string, unknown>;
  height?: number;
  fallbackRender?: React.ReactNode;
}

/**
 * Renders an Apache ECharts instance on a DOM container and automatically resizes on window resize.
 */
export const EChartCanvas: React.FC<EChartCanvasProps> = ({
  option,
  height = 300,
  fallbackRender,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartInstanceRef = useRef<EChartsInstanceLike | null>(null);

  useEffect(() => {
    const dom = containerRef.current;
    if (!dom || !window.echarts) return;

    if (!chartInstanceRef.current) {
      chartInstanceRef.current = window.echarts.init(dom, 'dark');
    }
    chartInstanceRef.current.setOption(
      {
        backgroundColor: 'transparent',
        ...option,
      },
      true
    );

    const handleResize = () => {
      chartInstanceRef.current?.resize();
    };
    window.addEventListener('resize', handleResize);
    return () => {
      window.removeEventListener('resize', handleResize);
    };
  }, [option]);

  useEffect(() => {
    return () => {
      chartInstanceRef.current?.dispose();
      chartInstanceRef.current = null;
    };
  }, []);

  if (typeof window !== 'undefined' && !window.echarts && fallbackRender) {
    return <>{fallbackRender}</>;
  }

  return (
    <div
      ref={containerRef}
      style={{ width: '100%', height: `${height}px` }}
      className="rounded-lg"
    />
  );
};
