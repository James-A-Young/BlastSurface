import React, { useState, useMemo, useEffect } from 'react';
import type {
  ProductDto,
  ProductDependencyTreeResponse,
  DependencyTreeNode,
  DependencyTreeFinding,
} from '../api/client.ts';
import { api } from '../api/client.ts';

interface ProductDependencyTreeViewProps {
  products: ProductDto[];
  selectedProductId: string;
  onSelectProduct: (productId: string) => void;
  onSelectFinding: (findingId: string) => void;
  initialTreeData?: ProductDependencyTreeResponse | null;
}

type ActiveCategoryTab = 'SOFTWARE' | 'CONTAINER';

export const ProductDependencyTreeView: React.FC<ProductDependencyTreeViewProps> = ({
  products,
  selectedProductId,
  onSelectProduct,
  onSelectFinding,
  initialTreeData,
}) => {
  const [activeCategory, setActiveCategory] =
    useState<ActiveCategoryTab>('SOFTWARE');
  const [treeData, setTreeData] = useState<ProductDependencyTreeResponse | null>(
    initialTreeData ?? null
  );
  const [loading, setLoading] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleScanProductSbom = async () => {
    if (!selectedProductId || scanning) return;
    setScanning(true);
    setError(null);
    try {
      const res = await api.scanProductSbom(selectedProductId);
      setTreeData(res.dependencyTree);
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : 'Failed to scan product SBOM'
      );
    } finally {
      setScanning(false);
    }
  };

  // Search & Filter state
  const [searchQuery, setSearchQuery] = useState('');
  const [vulnerableOnly, setVulnerableOnly] = useState(false);

  // Expanded nodes map (keyed by node id)
  const [expandedNodeIds, setExpandedNodeIds] = useState<Set<string>>(
    new Set()
  );

  // Fetch product dependency tree whenever selectedProductId changes
  useEffect(() => {
    if (!selectedProductId) return;

    // If initialTreeData matches the current selectedProductId, use it
    if (initialTreeData && initialTreeData.productId === selectedProductId) {
      setTreeData(initialTreeData);
      return;
    }

    let isCurrent = true;
    setLoading(true);
    setError(null);

    api
      .getProductDependencyTree(selectedProductId)
      .then((data) => {
        if (isCurrent) {
          setTreeData(data);
          setLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (isCurrent) {
          setError(
            err instanceof Error
              ? err.message
              : 'Failed to fetch product dependency tree'
          );
          setLoading(false);
        }
      });

    return () => {
      isCurrent = false;
    };
  }, [selectedProductId, initialTreeData]);

  const toggleExpand = (nodeId: string) => {
    setExpandedNodeIds((prev) => {
      const next = new Set(prev);
      if (next.has(nodeId)) {
        next.delete(nodeId);
      } else {
        next.add(nodeId);
      }
      return next;
    });
  };

  const expandAll = (nodes: DependencyTreeNode[]) => {
    const allIds = new Set<string>();
    const collect = (list: DependencyTreeNode[]) => {
      for (const n of list) {
        if (n.children && n.children.length > 0) {
          allIds.add(n.id);
          collect(n.children);
        }
      }
    };
    collect(nodes);
    setExpandedNodeIds(allIds);
  };

  const collapseAll = () => {
    setExpandedNodeIds(new Set());
  };

  // Filter tree nodes according to search and vulnerableOnly flags
  const rawTreeNodes = useMemo(() => {
    if (!treeData) return [];
    return activeCategory === 'SOFTWARE'
      ? treeData.softwareTree
      : treeData.containerTree;
  }, [treeData, activeCategory]);

  const filteredTreeNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();

    const matchesFilter = (node: DependencyTreeNode): boolean => {
      if (vulnerableOnly && node.findings.length === 0) {
        return false;
      }
      if (!q) return true;
      const matchesName = node.name.toLowerCase().includes(q);
      const matchesVer = node.version.toLowerCase().includes(q);
      const matchesRepo = node.repositoryName.toLowerCase().includes(q);
      const matchesManifest = node.manifestPath.toLowerCase().includes(q);
      const matchesCve = node.findings.some(
        (f) =>
          f.vulnerabilityId.toLowerCase().includes(q) ||
          f.summary.toLowerCase().includes(q)
      );
      return (
        matchesName ||
        matchesVer ||
        matchesRepo ||
        matchesManifest ||
        matchesCve
      );
    };

    const filterNodeAndChildren = (
      node: DependencyTreeNode
    ): DependencyTreeNode | null => {
      const selfMatches = matchesFilter(node);
      const matchingChildren = node.children
        .map(filterNodeAndChildren)
        .filter((child): child is DependencyTreeNode => child !== null);

      if (selfMatches || matchingChildren.length > 0) {
        return {
          ...node,
          children: matchingChildren,
        };
      }
      return null;
    };

    return rawTreeNodes
      .map(filterNodeAndChildren)
      .filter((n): n is DependencyTreeNode => n !== null);
  }, [rawTreeNodes, searchQuery, vulnerableOnly]);

  const activeProduct = products.find((p) => p.id === selectedProductId);

  return (
    <div className="space-y-6">
      {/* Header with Product Selector and Quick Context */}
      <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800 shadow-xl flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-xl">🌳</span>
            <h2 className="text-lg font-bold text-white tracking-wide">
              Product Dependency Tree & Drill-Down
            </h2>
            <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-indigo-950 text-indigo-200 border border-indigo-700/60 uppercase">
              Direct-First Architecture
            </span>
          </div>
          <p className="text-xs text-slate-300 mt-1 max-w-2xl">
            Inspect the full hierarchical dependency tree rolled up across all
            repositories in this Product. Direct dependencies are presented
            first; expand any row to trace transitive children, container base
            images, and OS packages.
          </p>
        </div>

        {/* Product Dropdown Selector and Refresh SBOM */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <label
              htmlFor="dep-product-select"
              className="text-xs font-bold text-slate-200"
            >
              Product:
            </label>
            <select
              id="dep-product-select"
              value={selectedProductId}
              onChange={(e) => onSelectProduct(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white font-bold text-xs focus:ring-2 focus:ring-indigo-500 transition cursor-pointer"
            >
              {products.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.slug})
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            onClick={handleScanProductSbom}
            disabled={scanning || loading}
            className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-bold text-xs transition flex items-center gap-1.5 shadow"
            title="Scan live SBOM from GitHub for all repositories in this product"
          >
            {scanning ? (
              <>
                <span className="animate-spin">⏳</span>
                <span>Scanning SBOM...</span>
              </>
            ) : (
              <>
                <span>⚡</span>
                <span>Refresh Live SBOM</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* KPI Breakdown Metrics Cards */}
      {treeData?.stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
          <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
            <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
              Direct Software
            </div>
            <div className="text-xl font-mono font-bold text-indigo-400 mt-1">
              {treeData.stats.totalDirectSoftware}
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              1st-level manifests
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
            <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
              Transitive Software
            </div>
            <div className="text-xl font-mono font-bold text-cyan-400 mt-1">
              {treeData.stats.totalTransitiveSoftware}
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              Sub-dependencies
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
            <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
              Container Images
            </div>
            <div className="text-xl font-mono font-bold text-blue-400 mt-1">
              {treeData.stats.totalDirectContainers}
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">Base images</div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
            <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
              Container OS pkgs
            </div>
            <div className="text-xl font-mono font-bold text-teal-400 mt-1">
              {treeData.stats.totalTransitiveContainers}
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              APK / Debian layers
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
            <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
              Software Vulns
            </div>
            <div
              className={`text-xl font-mono font-bold mt-1 ${
                treeData.stats.vulnerableSoftwareCount > 0
                  ? 'text-amber-400'
                  : 'text-emerald-400'
              }`}
            >
              {treeData.stats.vulnerableSoftwareCount}
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              Affected libraries
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
            <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
              Container Vulns
            </div>
            <div
              className={`text-xl font-mono font-bold mt-1 ${
                treeData.stats.vulnerableContainerCount > 0
                  ? 'text-rose-400'
                  : 'text-emerald-400'
              }`}
            >
              {treeData.stats.vulnerableContainerCount}
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              Affected layers
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
            <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
              Critical Findings
            </div>
            <div
              className={`text-xl font-mono font-bold mt-1 ${
                treeData.stats.criticalFindingsCount > 0
                  ? 'text-red-400 font-extrabold animate-pulse'
                  : 'text-emerald-400'
              }`}
            >
              {treeData.stats.criticalFindingsCount}
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              CVSS $\ge 9.0$ / KEV
            </div>
          </div>
        </div>
      )}

      {/* Main Container */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl shadow-xl overflow-hidden">
        {/* Category Segmented Tabs */}
        <div className="flex flex-wrap items-center justify-between border-b border-slate-800 bg-slate-950/60 p-3 px-5 gap-3">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveCategory('SOFTWARE')}
              className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold transition-all ${
                activeCategory === 'SOFTWARE'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/30 ring-1 ring-indigo-400'
                  : 'text-slate-300 hover:text-white hover:bg-slate-800/80'
              }`}
            >
              <span>📦</span>
              <span>Software Dependencies</span>
              {treeData && (
                <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-slate-900 text-indigo-300 font-mono">
                  {treeData.stats.totalDirectSoftware} direct /{' '}
                  {treeData.stats.totalTransitiveSoftware} transitive
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setActiveCategory('CONTAINER')}
              className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold transition-all ${
                activeCategory === 'CONTAINER'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/30 ring-1 ring-indigo-400'
                  : 'text-slate-300 hover:text-white hover:bg-slate-800/80'
              }`}
            >
              <span>🐳</span>
              <span>Container Dependencies</span>
              {treeData && (
                <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-slate-900 text-teal-300 font-mono">
                  {treeData.stats.totalDirectContainers} images /{' '}
                  {treeData.stats.totalTransitiveContainers} layers
                </span>
              )}
            </button>
          </div>

          {/* Expand / Collapse All */}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => expandAll(rawTreeNodes)}
              className="px-2.5 py-1 text-xs font-bold rounded bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
            >
              Expand All
            </button>
            <button
              type="button"
              onClick={collapseAll}
              className="px-2.5 py-1 text-xs font-bold rounded bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
            >
              Collapse All
            </button>
          </div>
        </div>

        {/* Search & Filter Bar */}
        <div className="p-3.5 px-5 bg-slate-900/60 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-3 flex-1 min-w-[280px]">
            <div className="relative flex-1 max-w-md">
              <input
                type="text"
                placeholder="Search packages, versions, CVE IDs, or manifest files..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white placeholder-slate-400 text-xs focus:ring-2 focus:ring-indigo-500 focus:outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear Search"
                  className="absolute right-2.5 top-1.5 text-slate-400 hover:text-white font-bold"
                >
                  ✕
                </button>
              )}
            </div>

            <label className="flex items-center gap-2 cursor-pointer text-slate-200 font-semibold select-none">
              <input
                type="checkbox"
                checked={vulnerableOnly}
                onChange={(e) => setVulnerableOnly(e.target.checked)}
                className="rounded bg-slate-950 border-slate-700 text-indigo-600 focus:ring-indigo-500"
              />
              <span>Vulnerable Only</span>
            </label>
          </div>

          <div className="text-slate-300 font-medium">
            Showing <strong className="text-white">{filteredTreeNodes.length}</strong>{' '}
            direct {activeCategory.toLowerCase()} root
            {filteredTreeNodes.length === 1 ? '' : 's'}
          </div>
        </div>

        {/* Tree Table Header */}
        <div className="grid grid-cols-12 gap-3 p-3 px-5 text-[11px] font-bold text-slate-300 uppercase tracking-wider bg-slate-950/80 border-b border-slate-800 select-none">
          <div className="col-span-5 md:col-span-4">Dependency / Package</div>
          <div className="col-span-2">Version & Ecosystem</div>
          <div className="col-span-2 hidden md:block">Manifest Source</div>
          <div className="col-span-2 hidden md:block">Repository</div>
          <div className="col-span-5 md:col-span-2 text-right">Vulnerabilities & Risk</div>
        </div>

        {/* Tree Content */}
        {loading ? (
          <div className="p-12 text-center text-slate-300">
            <div className="animate-spin inline-block w-6 h-6 border-2 border-indigo-500 border-t-transparent rounded-full mb-2"></div>
            <div>Loading product dependency hierarchy...</div>
          </div>
        ) : error ? (
          <div className="p-8 text-center text-rose-300 bg-rose-950/30 border border-rose-900/50 m-4 rounded-xl">
            <strong>Error loading tree:</strong> {error}
          </div>
        ) : filteredTreeNodes.length === 0 ? (
          <div className="p-12 text-center text-slate-300">
            {searchQuery || vulnerableOnly ? (
              <p>
                No dependencies match the current filters. Try clearing your
                search or unchecking &quot;Vulnerable Only&quot;.
              </p>
            ) : (
              <p>
                No {activeCategory.toLowerCase()} dependencies detected for this
                product. Ensure repositories have been scanned with SBOM.
              </p>
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {filteredTreeNodes.map((directNode) => (
              <TreeNodeRow
                key={directNode.id}
                node={directNode}
                depth={0}
                isExpanded={expandedNodeIds.has(directNode.id)}
                onToggleExpand={() => toggleExpand(directNode.id)}
                expandedNodeIds={expandedNodeIds}
                onToggleChildExpand={toggleExpand}
                onSelectFinding={onSelectFinding}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

interface TreeNodeRowProps {
  node: DependencyTreeNode;
  depth: number;
  isExpanded: boolean;
  onToggleExpand: () => void;
  expandedNodeIds: Set<string>;
  onToggleChildExpand: (nodeId: string) => void;
  onSelectFinding: (findingId: string) => void;
}

const TreeNodeRow: React.FC<TreeNodeRowProps> = ({
  node,
  depth,
  isExpanded,
  onToggleExpand,
  expandedNodeIds,
  onToggleChildExpand,
  onSelectFinding,
}) => {
  const hasChildren = node.children && node.children.length > 0;
  const isDirect = node.isDirect;

  // Ecosystem badge colors
  const ecosystemBadge = useMemo(() => {
    switch (node.ecosystem.toLowerCase()) {
      case 'container':
      case 'docker':
        return 'bg-blue-950 text-blue-200 border-blue-700/60';
      case 'apk':
      case 'alpine':
        return 'bg-teal-950 text-teal-200 border-teal-700/60';
      case 'deb':
      case 'debian':
        return 'bg-red-950 text-red-200 border-red-700/60';
      case 'npm':
        return 'bg-rose-950 text-rose-200 border-rose-700/60';
      case 'pypi':
        return 'bg-amber-950 text-amber-200 border-amber-700/60';
      default:
        return 'bg-slate-800 text-slate-200 border-slate-700';
    }
  }, [node.ecosystem]);

  return (
    <>
      <div
        className={`grid grid-cols-12 gap-3 p-3 px-5 items-center transition-colors text-xs ${
          depth === 0
            ? 'bg-slate-900/70 hover:bg-slate-800/60'
            : 'bg-slate-950/70 hover:bg-slate-900/60'
        } ${node.findings.length > 0 ? 'border-l-4 border-l-rose-500' : ''}`}
      >
        {/* Name Column with Expansion Toggle and Depth Indentation */}
        <div className="col-span-5 md:col-span-4 flex items-center gap-2">
          {/* Depth Indentation Guide */}
          {depth > 0 && (
            <div
              style={{ width: `${depth * 24}px` }}
              className="flex items-center justify-end pr-1 text-slate-400 font-mono select-none"
            >
              └──
            </div>
          )}

          {/* Expansion Chevron Button */}
          {hasChildren ? (
            <button
              type="button"
              onClick={onToggleExpand}
              aria-label={
                isExpanded
                  ? `Collapse children of ${node.name}`
                  : `Expand children of ${node.name}`
              }
              className="w-5 h-5 flex items-center justify-center rounded bg-slate-800 hover:bg-slate-700 text-slate-200 transition font-bold text-[10px]"
            >
              {isExpanded ? '▼' : '▶'}
            </button>
          ) : (
            <span className="w-5 text-center text-slate-400 font-mono text-[10px]">
              •
            </span>
          )}

          {/* Package Icon & Name */}
          <div className="flex flex-col min-w-0">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="font-mono font-bold text-white text-sm truncate">
                {node.name}
              </span>
              {isDirect ? (
                <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-indigo-950 text-indigo-200 border border-indigo-700/50">
                  DIRECT
                </span>
              ) : (
                <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700">
                  TRANSITIVE
                </span>
              )}
              {hasChildren && (
                <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-cyan-950 text-cyan-200 border border-cyan-800/50">
                  {node.children.length} child
                  {node.children.length === 1 ? '' : 'ren'}
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Version & Ecosystem */}
        <div className="col-span-2 flex items-center gap-1.5 flex-wrap">
          <code className="text-white font-mono font-semibold bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800 text-[11px]">
            {node.version}
          </code>
          <span
            className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase border ${ecosystemBadge}`}
          >
            {node.ecosystem}
          </span>
        </div>

        {/* Manifest Source */}
        <div className="col-span-2 hidden md:block">
          <span className="font-mono text-slate-300 text-[11px] bg-slate-950/60 px-2 py-0.5 rounded border border-slate-800">
            {node.manifestPath}
          </span>
        </div>

        {/* Repository */}
        <div className="col-span-2 hidden md:block">
          <span className="text-slate-200 font-medium text-[11px] truncate block">
            {node.repositoryName}
          </span>
        </div>

        {/* Vulnerabilities & Risk Score */}
        <div className="col-span-5 md:col-span-2 flex items-center justify-end gap-1.5 flex-wrap">
          {node.findings.length === 0 ? (
            <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-200 border border-emerald-700/60 text-[11px] font-bold">
              Clean ✓
            </span>
          ) : (
            node.findings.map((finding) => {
              const isCrit = finding.severity === 'CRITICAL';
              return (
                <button
                  key={finding.id}
                  type="button"
                  onClick={() => onSelectFinding(finding.id)}
                  title={`${finding.vulnerabilityId}: ${finding.summary} (Risk Score: ${finding.riskScore.toFixed(1)}). Click to open remediation drawer.`}
                  className={`px-2 py-0.5 rounded font-bold text-[11px] flex items-center gap-1 border transition-all hover:scale-105 ${
                    isCrit
                      ? 'bg-rose-950 text-rose-200 border-rose-500 hover:bg-rose-900 shadow-sm shadow-rose-900/40 animate-pulse'
                      : 'bg-amber-950 text-amber-200 border-amber-500 hover:bg-amber-900'
                  }`}
                >
                  <span>{finding.vulnerabilityId}</span>
                  <span className="font-mono text-[10px] opacity-80">
                    ({finding.riskScore.toFixed(1)})
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Render Transitive Children Recursively when Expanded */}
      {hasChildren &&
        isExpanded &&
        node.children.map((childNode) => (
          <TreeNodeRow
            key={childNode.id}
            node={childNode}
            depth={depth + 1}
            isExpanded={expandedNodeIds.has(childNode.id)}
            onToggleExpand={() => onToggleChildExpand(childNode.id)}
            expandedNodeIds={expandedNodeIds}
            onToggleChildExpand={onToggleChildExpand}
            onSelectFinding={onSelectFinding}
          />
        ))}
    </>
  );
};
