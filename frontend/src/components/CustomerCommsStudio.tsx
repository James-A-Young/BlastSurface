import React, { useEffect, useState } from 'react';
import type {
  CustomerConsolidatedCommResult,
  CustomerSummaryDto,
} from '../../../packages/shared/src/index.ts';
import { api, type ProductDto } from '../api/client.ts';

export const CustomerCommsStudio: React.FC<{
  customers: CustomerSummaryDto[];
  products: ProductDto[];
  initialCustomerId?: string | null;
  commsHistory: CustomerConsolidatedCommResult[];
  onRefresh: () => void;
}> = ({
  customers,
  products,
  initialCustomerId,
  commsHistory,
  onRefresh,
}) => {
  const [selectedCustomerId, setSelectedCustomerId] = useState<string>(
    initialCustomerId || customers[0]?.customerId || ''
  );
  const [selectedProductIds, setSelectedProductIds] = useState<string[]>([]);
  const [patchTimelineWindow, setPatchTimelineWindow] = useState<string>(
    'Within 48 Hours — Scheduled Maintenance Window (02:00 UTC)'
  );
  const [targetReleaseVersion, setTargetReleaseVersion] = useState<string>(
    'BlastPay v3.2.1 / ZeroTrust v4.0.2'
  );
  const [customerNextSteps, setCustomerNextSteps] = useState<string>(
    'Managed cloud deployments will be updated automatically. Customers pinned to a specific release tag (e.g., v2.4.0 or v1.8.2) should update their tag pointer after release publication.'
  );
  const [generatedComm, setGeneratedComm] =
    useState<CustomerConsolidatedCommResult | null>(null);
  const [editableMarkdown, setEditableMarkdown] = useState<string>('');
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    if (initialCustomerId) {
      setSelectedCustomerId(initialCustomerId);
    }
  }, [initialCustomerId]);

  useEffect(() => {
    const cust = customers.find((c) => c.customerId === selectedCustomerId);
    if (cust) {
      const deployedPids = Array.from(
        new Set(cust.deployments.map((d) => d.productId))
      );
      setSelectedProductIds(deployedPids);
    }
  }, [selectedCustomerId, customers]);

  const toggleProduct = (productId: string) => {
    setSelectedProductIds((prev) =>
      prev.includes(productId)
        ? prev.filter((id) => id !== productId)
        : [...prev, productId]
    );
  };

  const handleGeneratePreview = async () => {
    if (!selectedCustomerId) return;
    setBusy(true);
    setStatusMessage(null);
    try {
      const res = await api.generateCustomerComm({
        customerId: selectedCustomerId,
        productIds: selectedProductIds,
        placeholders: {
          patchTimelineWindow,
          targetReleaseVersion,
          customerNextSteps,
        },
        sendViaResend: false,
      });
      setGeneratedComm(res);
      setEditableMarkdown(res.markdownBody);
      onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const handleDispatchViaResend = async () => {
    if (!selectedCustomerId) return;
    setBusy(true);
    setStatusMessage(null);
    try {
      const res = await api.generateCustomerComm({
        customerId: selectedCustomerId,
        productIds: selectedProductIds,
        placeholders: {
          patchTimelineWindow,
          targetReleaseVersion,
          customerNextSteps,
        },
        customMarkdownBody: editableMarkdown || undefined,
        sendViaResend: true,
      });
      setGeneratedComm(res);
      setEditableMarkdown(res.markdownBody);
      setStatusMessage(
        `Consolidated Customer Comm dispatched via Resend (${res.resendEmailId}) to ${res.customerName}`
      );
      onRefresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <div className="lg:col-span-5 bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-4">
        <div>
          <h3 className="text-sm font-bold text-white">
            Consolidated Customer Comms Customisation (1 Comm per Customer)
          </h3>
          <p className="text-xs text-slate-300 mt-0.5">
            Generates a single non-technical, customer-facing security advisory
            for any Customer and selected set of Products—focused on impact,
            contextual risk, recommended mitigations, and patch timeline / next
            steps.
          </p>
        </div>

        <div className="space-y-3 text-xs">
          <div>
            <label className="block text-slate-200 font-bold mb-1">
              1. Select Target Customer
            </label>
            <select
              value={selectedCustomerId}
              onChange={(e) => setSelectedCustomerId(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-slate-100"
            >
              {customers.map((c) => (
                <option key={c.customerId} value={c.customerId}>
                  {c.name} (Max Risk: {c.maxRiskScore.toFixed(2)} •{' '}
                  {c.deployments.length} deployments)
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-slate-200 font-bold mb-1">
              2. Select Products to Consolidate into 1 Comm
            </label>
            <div className="space-y-1.5 bg-slate-950 p-2.5 rounded-lg border border-slate-800">
              {products.map((prod) => (
                <label
                  key={prod.id}
                  className="flex items-center justify-between cursor-pointer py-1"
                >
                  <span className="flex items-center gap-2 text-slate-100 font-medium">
                    <input
                      type="checkbox"
                      checked={selectedProductIds.includes(prod.id)}
                      onChange={() => toggleProduct(prod.id)}
                    />
                    {prod.name}
                  </span>
                  <span className="font-mono text-[11px] text-slate-300 font-semibold">
                    Max Risk {prod.maxRiskScore.toFixed(2)}
                  </span>
                </label>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-slate-200 font-bold mb-1">
              3. Patch Timeline / Maintenance Window Placeholder
            </label>
            <input
              type="text"
              value={patchTimelineWindow}
              onChange={(e) => setPatchTimelineWindow(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-1.5 text-slate-100"
            />
          </div>

          <div>
            <label className="block text-slate-200 font-bold mb-1">
              4. Planned Patched Release Version Placeholder
            </label>
            <input
              type="text"
              value={targetReleaseVersion}
              onChange={(e) => setTargetReleaseVersion(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-1.5 text-slate-100"
            />
          </div>

          <div>
            <label className="block text-slate-200 font-bold mb-1">
              5. Customer Next Steps Placeholder
            </label>
            <textarea
              rows={3}
              value={customerNextSteps}
              onChange={(e) => setCustomerNextSteps(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-1.5 text-slate-100"
            />
          </div>

          <div className="flex gap-2 pt-2">
            <button
              type="button"
              disabled={busy || selectedProductIds.length === 0}
              onClick={handleGeneratePreview}
              className="flex-1 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-bold transition shadow-sm"
            >
              {busy ? 'Generating...' : 'Generate 1-Comm Draft'}
            </button>
            <button
              type="button"
              disabled={busy || selectedProductIds.length === 0}
              onClick={handleDispatchViaResend}
              className="flex-1 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold transition shadow-sm"
            >
              Send to Customer via Resend
            </button>
          </div>

          {statusMessage && (
            <div className="p-2.5 rounded-lg bg-emerald-950/80 border border-emerald-500/50 text-emerald-200 text-xs font-medium">
              {statusMessage}
            </div>
          )}
        </div>
      </div>

      <div className="lg:col-span-7 bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-white">
              Customer-Facing Advisory Preview & Editor (Non-Technical)
            </h3>
            <p className="text-xs text-slate-300">
              Internal repository and branch names are automatically redacted.
            </p>
          </div>
          {generatedComm && (
            <span className="px-2.5 py-1 rounded bg-indigo-950 text-indigo-200 border border-indigo-400/50 font-mono text-xs font-semibold">
              Customer Max Risk: {generatedComm.customerMaxRiskScore.toFixed(2)}
            </span>
          )}
        </div>

        <textarea
          rows={18}
          value={
            editableMarkdown ||
            'Click "Generate 1-Comm Draft" on the left to produce a consolidated customer security advisory across the selected Products.'
          }
          onChange={(e) => setEditableMarkdown(e.target.value)}
          className="w-full flex-1 rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-xs text-slate-200 leading-relaxed"
        />

        {commsHistory.length > 0 && (
          <div className="border-t border-slate-800 pt-3">
            <div className="text-xs font-bold text-slate-200 mb-2">
              Recent Generated Customer Advisories ({commsHistory.length})
            </div>
            <div className="space-y-1.5 max-h-36 overflow-y-auto no-scrollbar">
              {commsHistory.slice(0, 5).map((item) => (
                <div
                  key={item.id}
                  onClick={() => {
                    setGeneratedComm(item);
                    setEditableMarkdown(item.markdownBody);
                  }}
                  className="flex items-center justify-between p-2 rounded bg-slate-950 hover:bg-slate-800 cursor-pointer text-xs border border-slate-800"
                >
                  <div>
                    <span className="font-semibold text-slate-100">
                      {item.subject}
                    </span>
                  </div>
                  <div className="text-right font-mono text-[11px] text-slate-300 font-medium">
                    {item.resendEmailId
                      ? `Sent (${item.resendEmailId})`
                      : 'Draft'}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
