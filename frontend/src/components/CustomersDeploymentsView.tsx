import React, { useState } from 'react';
import type {
  CloudProvider,
  CustomerEnvironmentRiskSummary,
  CustomerSummaryDto,
  DeploymentEnvironment,
  DeploymentTrackingMode,
  NetworkExposure,
  WafProvider,
} from '../../../packages/shared/src/index.ts';
import { api } from '../api/client.ts';

export const CustomersDeploymentsView: React.FC<{
  customers: CustomerSummaryDto[];
  onUpdated: () => void;
  onOpenCommsForCustomer: (customerId: string) => void;
}> = ({ customers, onUpdated, onOpenCommsForCustomer }) => {
  const [editingDepId, setEditingDepId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const handleSaveDeployment = async (
    dep: CustomerEnvironmentRiskSummary,
    patch: {
      environment?: DeploymentEnvironment;
      trackingMode?: DeploymentTrackingMode;
      pinnedReleaseTag?: string | null;
      useProductDefaultMitigations?: boolean;
      networkExposure?: NetworkExposure;
      cloudProvider?: CloudProvider;
      wafProvider?: WafProvider;
    }
  ) => {
    setSaving(true);
    try {
      await api.updateCustomerDeployment(dep.deploymentId, {
        environment: patch.environment ?? dep.environment,
        trackingMode: patch.trackingMode ?? dep.trackingMode,
        pinnedReleaseTag:
          patch.pinnedReleaseTag !== undefined
            ? patch.pinnedReleaseTag
            : dep.pinnedReleaseTag,
        useProductDefaultMitigations:
          patch.useProductDefaultMitigations ??
          dep.useProductDefaultMitigations,
        hostingMitigationConfig: {
          ...dep.effectiveMitigationConfig,
          environment: patch.environment ?? dep.environment,
          networkExposure:
            patch.networkExposure ??
            dep.effectiveMitigationConfig.networkExposure,
          cloudProvider:
            patch.cloudProvider ?? dep.effectiveMitigationConfig.cloudProvider,
          wafProvider:
            patch.wafProvider ?? dep.effectiveMitigationConfig.wafProvider,
        },
      });
      setEditingDepId(null);
      onUpdated();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
        <h3 className="text-sm font-bold text-white">
          Customers & Multi-Environment Product Deployments
        </h3>
        <p className="text-xs text-slate-300 mt-0.5">
          Products can be deployed to multiple Customers and Environments. Each
          Customer has its own <b className="text-white">Maximum Active Risk Score</b>, supports
          tracking <code className="text-indigo-200">LATEST</code> or a <b className="text-white">Pinned Release Tag</b>, and
          inherits Product default mitigations with per-environment overrides (
          <b className="text-amber-200">0.00 mitigation credit for Non-Production</b>).
        </p>
      </div>

      {customers.map((customer) => (
        <div
          key={customer.customerId}
          className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
            <div>
              <div className="flex items-center gap-2">
                <h4 className="text-base font-bold text-white">
                  {customer.name}
                </h4>
                <span className="px-2 py-0.5 rounded bg-indigo-950 text-indigo-200 border border-indigo-400/50 text-[11px] font-bold">
                  {customer.tier}
                </span>
              </div>
              <div className="text-xs text-slate-300 mt-0.5 font-medium">
                Contacts: {customer.contactEmails.join(', ')}
              </div>
            </div>

            <div className="flex items-center gap-4">
              <div className="text-right">
                <span className="text-[11px] text-slate-300 font-semibold block">
                  Customer Max Risk Score
                </span>
                <span
                  className={`font-mono text-lg font-extrabold ${
                    customer.maxRiskScore >= 7.0
                      ? 'text-red-300'
                      : 'text-emerald-300'
                  }`}
                >
                  {customer.maxRiskScore.toFixed(2)} / 10.00
                </span>
              </div>
              <button
                type="button"
                onClick={() => onOpenCommsForCustomer(customer.customerId)}
                className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-bold transition shadow-sm"
              >
                Generate 1-Comm Customer Advisory
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {customer.deployments.map((dep) => {
              const isEditing = editingDepId === dep.deploymentId;
              return (
                <div
                  key={dep.deploymentId}
                  className="bg-slate-950/90 border border-slate-800 rounded-lg p-3 space-y-2.5 text-xs"
                >
                  <div className="flex items-start justify-between">
                    <div>
                      <div className="font-bold text-indigo-200">
                        {dep.productName}
                      </div>
                      <div className="flex items-center gap-1.5 mt-1">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                            dep.environment === 'PRODUCTION'
                              ? 'bg-emerald-950 text-emerald-200 border border-emerald-500/50'
                              : 'bg-amber-950 text-amber-200 border border-amber-500/50'
                          }`}
                        >
                          {dep.environment}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-100 font-mono text-[10px] border border-slate-700">
                          {dep.trackingMode === 'PINNED_TAG' &&
                          dep.pinnedReleaseTag
                            ? `Tag: ${dep.pinnedReleaseTag}`
                            : 'Tracking: LATEST'}
                        </span>
                      </div>
                    </div>
                    <div className="text-right">
                      <span className="text-[10px] text-slate-300 font-semibold block">
                        Env Max Risk
                      </span>
                      <span
                        className={`font-mono font-extrabold text-sm ${
                          dep.maxRiskScore >= 7.0
                            ? 'text-red-300'
                            : 'text-slate-100'
                        }`}
                      >
                        {dep.maxRiskScore.toFixed(2)}
                      </span>
                    </div>
                  </div>

                  <div className="p-2 rounded bg-slate-900 border border-slate-800/80 space-y-1">
                    <div className="flex justify-between">
                      <span className="text-slate-300">
                        Effective Mitigation:
                      </span>
                      <span className="font-mono font-bold text-emerald-300">
                        -{dep.effectiveMitigationScore.toFixed(2)}
                      </span>
                    </div>
                    {dep.environment !== 'PRODUCTION' ? (
                      <div className="text-[11px] text-amber-200 font-medium">
                        Non-Prod Policy: 0.00 mitigation credit (entry point)
                      </div>
                    ) : (
                      <div className="text-[11px] text-slate-300">
                        {dep.useProductDefaultMitigations
                          ? 'Inherits Product Default'
                          : 'Custom Customer Override'}{' '}
                        • {dep.effectiveMitigationConfig.cloudProvider} •{' '}
                        {dep.effectiveMitigationConfig.networkExposure} • WAF:{' '}
                        {dep.effectiveMitigationConfig.wafProvider}
                      </div>
                    )}
                  </div>

                  {!isEditing ? (
                    <button
                      type="button"
                      onClick={() => setEditingDepId(dep.deploymentId)}
                      className="w-full py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-100 font-semibold border border-slate-700 transition"
                    >
                      Configure Tag Pinning & Mitigations
                    </button>
                  ) : (
                    <DeploymentEditorForm
                      dep={dep}
                      saving={saving}
                      onCancel={() => setEditingDepId(null)}
                      onSave={(patch) => handleSaveDeployment(dep, patch)}
                    />
                  )}
                </div>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
};

const DeploymentEditorForm: React.FC<{
  dep: CustomerEnvironmentRiskSummary;
  saving: boolean;
  onCancel: () => void;
  onSave: (patch: {
    environment: DeploymentEnvironment;
    trackingMode: DeploymentTrackingMode;
    pinnedReleaseTag: string | null;
    useProductDefaultMitigations: boolean;
    networkExposure: NetworkExposure;
    cloudProvider: CloudProvider;
    wafProvider: WafProvider;
  }) => void;
}> = ({ dep, saving, onCancel, onSave }) => {
  const [environment, setEnvironment] = useState<DeploymentEnvironment>(
    dep.environment
  );
  const [trackingMode, setTrackingMode] = useState<DeploymentTrackingMode>(
    dep.trackingMode
  );
  const [pinnedTag, setPinnedTag] = useState<string>(
    dep.pinnedReleaseTag ?? 'v2.4.0'
  );
  const [useDefault, setUseDefault] = useState<boolean>(
    dep.useProductDefaultMitigations
  );
  const [networkExposure, setNetworkExposure] = useState<NetworkExposure>(
    dep.effectiveMitigationConfig.networkExposure
  );
  const [cloudProvider, setCloudProvider] = useState<CloudProvider>(
    dep.effectiveMitigationConfig.cloudProvider
  );
  const [wafProvider, setWafProvider] = useState<WafProvider>(
    dep.effectiveMitigationConfig.wafProvider
  );

  return (
    <div className="space-y-2 pt-2 border-t border-slate-800">
      <div>
        <label className="block text-[11px] text-slate-200 font-semibold mb-0.5">
          Environment (Non-Prod = 0.00 Mitigation)
        </label>
        <select
          value={environment}
          onChange={(e) =>
            setEnvironment(e.target.value as DeploymentEnvironment)
          }
          className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-slate-100"
        >
          <option value="PRODUCTION">PRODUCTION</option>
          <option value="STAGING">STAGING (0.00 Mitigation)</option>
          <option value="DEVELOPMENT">DEVELOPMENT (0.00 Mitigation)</option>
        </select>
      </div>

      <div className="grid grid-cols-2 gap-2">
        <div>
          <label className="block text-[11px] text-slate-200 font-semibold mb-0.5">
            Release Tracking
          </label>
          <select
            value={trackingMode}
            onChange={(e) =>
              setTrackingMode(e.target.value as DeploymentTrackingMode)
            }
            className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-slate-100"
          >
            <option value="LATEST">LATEST (main)</option>
            <option value="PINNED_TAG">PINNED_TAG</option>
          </select>
        </div>
        {trackingMode === 'PINNED_TAG' && (
          <div>
            <label className="block text-[11px] text-slate-200 font-semibold mb-0.5">
              Specific Git Tag
            </label>
            <input
              type="text"
              value={pinnedTag}
              onChange={(e) => setPinnedTag(e.target.value)}
              placeholder="e.g. v2.4.0"
              className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-slate-100 font-mono"
            />
          </div>
        )}
      </div>

      <label className="flex items-center gap-2 text-[11px] text-slate-200 font-medium cursor-pointer">
        <input
          type="checkbox"
          checked={useDefault}
          onChange={(e) => setUseDefault(e.target.checked)}
        />
        Use Product Default Hosting Mitigations
      </label>

      {!useDefault && environment === 'PRODUCTION' && (
        <div className="space-y-1.5 pl-2 border-l-2 border-indigo-500/50">
          <div>
            <label className="block text-[10px] text-slate-200 font-semibold">
              Network Exposure
            </label>
            <select
              value={networkExposure}
              onChange={(e) =>
                setNetworkExposure(e.target.value as NetworkExposure)
              }
              className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-slate-100"
            >
              <option value="PUBLIC_INTERNET">PUBLIC_INTERNET (0.0)</option>
              <option value="INTERNAL_VPC_ONLY">INTERNAL_VPC_ONLY (-0.8)</option>
              <option value="AIRGAPPED_PRIVATE_SUBNET">
                AIRGAPPED_PRIVATE_SUBNET (-1.2)
              </option>
            </select>
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            <div>
              <label className="block text-[10px] text-slate-200 font-semibold">Cloud</label>
              <select
                value={cloudProvider}
                onChange={(e) =>
                  setCloudProvider(e.target.value as CloudProvider)
                }
                className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-slate-100"
              >
                <option value="AWS">AWS</option>
                <option value="GCP">GCP</option>
                <option value="AZURE">AZURE</option>
                <option value="ON_PREM">ON_PREM</option>
              </select>
            </div>
            <div>
              <label className="block text-[10px] text-slate-200 font-semibold">WAF</label>
              <select
                value={wafProvider}
                onChange={(e) => setWafProvider(e.target.value as WafProvider)}
                className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-slate-100"
              >
                <option value="CLOUDFLARE_ENTERPRISE">
                  CLOUDFLARE_ENTERPRISE
                </option>
                <option value="AWS_WAF_MANAGED">AWS_WAF_MANAGED</option>
                <option value="GCP_CLOUD_ARMOR">GCP_CLOUD_ARMOR</option>
                <option value="AKAMAI">AKAMAI</option>
                <option value="NONE">NONE</option>
              </select>
            </div>
          </div>
        </div>
      )}

      <div className="flex gap-2 pt-1">
        <button
          type="button"
          disabled={saving}
          onClick={() =>
            onSave({
              environment,
              trackingMode,
              pinnedReleaseTag:
                trackingMode === 'PINNED_TAG' ? pinnedTag : null,
              useProductDefaultMitigations: useDefault,
              networkExposure,
              cloudProvider,
              wafProvider,
            })
          }
          className="flex-1 py-1 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
        >
          {saving ? 'Saving...' : 'Save & Recalculate'}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="px-2.5 py-1 rounded bg-slate-800 text-slate-300"
        >
          Cancel
        </button>
      </div>
    </div>
  );
};
