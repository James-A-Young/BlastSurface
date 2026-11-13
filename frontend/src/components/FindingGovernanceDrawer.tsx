import React, { useEffect, useState } from 'react';
import { api, type FindingDetailResponse } from '../api/client.ts';

export const FindingGovernanceDrawer: React.FC<{
  findingId: string | null;
  onClose: () => void;
  onUpdated: () => void;
}> = ({ findingId, onClose, onUpdated }) => {
  const [detail, setDetail] = useState<FindingDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [commentText, setCommentText] = useState('');
  const [waiverReason, setWaiverReason] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const loadDetail = async (id: string) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const data = await api.getFindingDetail(id);
      setDetail(data);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load finding');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (findingId) {
      loadDetail(findingId);
    } else {
      setDetail(null);
    }
  }, [findingId]);

  if (!findingId) return null;

  const handleManualCopilot = async () => {
    setBusyAction('copilot');
    setErrorMsg(null);
    try {
      await api.triggerManualCopilotAnalysis(findingId);
      await loadDetail(findingId);
      onUpdated();
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'GitHub Organization Copilot evaluation failed'
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleTriggerRemediation = async () => {
    setBusyAction('remediate');
    setErrorMsg(null);
    try {
      await api.triggerRemediation(findingId);
      await loadDetail(findingId);
      onUpdated();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Remediation failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddComment = async () => {
    if (!commentText.trim()) return;
    setBusyAction('comment');
    try {
      await api.addComment(
        findingId,
        'secops-engineer@blastsurface.io',
        commentText.trim()
      );
      setCommentText('');
      await loadDetail(findingId);
      onUpdated();
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddWaiver = async () => {
    if (!waiverReason.trim()) return;
    setBusyAction('waiver');
    try {
      await api.addWaiver(
        findingId,
        'ciso@blastsurface.io',
        waiverReason.trim(),
        30
      );
      setWaiverReason('');
      await loadDetail(findingId);
      onUpdated();
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="w-full max-w-2xl bg-slate-900 border-l border-slate-800 h-full overflow-y-auto no-scrollbar p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div>
            <span className="text-xs uppercase tracking-wider text-indigo-200 font-bold">
              Vulnerability Triage, Copilot True-Risk & Waivers
            </span>
            <h3 className="text-lg font-bold text-white font-mono">
              {detail?.vulnerability.id ?? findingId}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-100 font-bold text-xs border border-slate-700"
          >
            Close
          </button>
        </div>

        {loading && (
          <div className="text-xs text-slate-300 font-medium">Loading finding details...</div>
        )}

        {errorMsg && (
          <div className="p-3 rounded-lg bg-red-950/80 border border-red-500/50 text-red-200 text-xs font-semibold">
            {errorMsg}
          </div>
        )}

        {detail && (
          <div className="space-y-4 text-xs">
            {/* Formula Breakdown */}
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-bold text-white">
                  Risk Score Formula Breakdown
                </span>
                <span className="font-mono text-base font-extrabold text-red-300">
                  {detail.finding.riskScore.toFixed(2)} / 10.00
                </span>
              </div>
              <div className="font-mono text-[11px] text-slate-200 bg-slate-900 p-2 rounded border border-slate-800">
                (CVSS {detail.vulnerability.cvssBaseScore.toFixed(1)} × 0.4) +
                (EPSS {detail.vulnerability.epssProbability.toFixed(3)} × 3.0) +
                (CISA_KEV {detail.vulnerability.inCisaKev ? '3.0' : '0.0'}) -
                Hosting_Mitigation (
                {detail.finding.hostingMitigationApplied.toFixed(2)}) -
                AI_Mitigation ({detail.finding.aiMitigationApplied.toFixed(2)})
              </div>
              <div className="grid grid-cols-2 gap-2 text-[11px] text-slate-300 font-medium">
                <div>
                  Product: <b className="text-white">{detail.product.name}</b>
                </div>
                <div>
                  Repository:{' '}
                  <b className="text-white font-mono">
                    {detail.repository.owner}/{detail.repository.name} (
                    {detail.finding.gitRef})
                  </b>
                </div>
                <div>
                  Package:{' '}
                  <b className="text-white font-mono">
                    {detail.package.name}@{detail.package.version}
                  </b>
                </div>
                <div>
                  OSV Minimal Fix:{' '}
                  <b className="text-emerald-300 font-mono font-bold">
                    {detail.packageVulnerability?.fixedVersion ??
                      'None (Issue + @copilot)'}
                  </b>
                </div>
              </div>
            </div>

            {/* Automated Remediation Status */}
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-bold text-white">
                  Deterministic Patching & GitHub Action
                </span>
                <button
                  type="button"
                  disabled={busyAction === 'remediate'}
                  onClick={handleTriggerRemediation}
                  className="px-3 py-1 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-bold"
                >
                  {busyAction === 'remediate'
                    ? 'Running Octokit Pipeline...'
                    : detail.packageVulnerability?.fixedVersion
                      ? 'Re-Run Deterministic PR Pipeline'
                      : 'Open GitHub Issue + Assign @copilot'}
                </button>
              </div>
              {detail.finding.remediationPrUrl && (
                <div className="p-2 rounded bg-indigo-950 text-indigo-100 border border-indigo-400/50 font-mono">
                  PR Opened: {detail.finding.remediationPrUrl} (Branch:{' '}
                  {detail.finding.remediationBranch} • Label:
                  security-patch-automated)
                </div>
              )}
              {detail.finding.remediationIssueUrl && (
                <div className="p-2 rounded bg-amber-950 text-amber-200 border border-amber-500/50 font-mono">
                  Issue Opened (No Auto-Fix Available):{' '}
                  {detail.finding.remediationIssueUrl} • @copilot Assigned:{' '}
                  {detail.finding.copilotAssignedToIssue ? 'YES' : 'No'}
                </div>
              )}
            </div>

            {/* Org-Billed GitHub Copilot True-Risk Analysis */}
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between">
                <div>
                  <span className="font-bold text-white block">
                    GitHub Organization Copilot True-Risk Analysis
                  </span>
                  <span className="text-[11px] text-slate-300 font-medium">
                    Uses org Copilot entitlement • Token guardrail: Manual
                    trigger or {detail.product.copilotCooldownDays}-day cooldown
                  </span>
                </div>
                <button
                  type="button"
                  disabled={busyAction === 'copilot'}
                  onClick={handleManualCopilot}
                  className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
                >
                  {busyAction === 'copilot'
                    ? 'Analyzing via Org Copilot...'
                    : 'Invoke Manual Copilot Analysis'}
                </button>
              </div>

              {detail.finding.copilotAnalysisDoc ? (
                <div className="space-y-2 bg-slate-900 p-3 rounded-lg border border-slate-800">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5 border-b border-slate-800">
                    <span className="text-[11px] font-mono text-slate-400">
                      Analyzer:{' '}
                      <b className="text-slate-200">
                        {detail.finding.copilotAnalysisDoc.modelUsed ?? 'GitHub Copilot'}
                      </b>
                    </span>
                    {detail.finding.copilotAnalysisDoc.patchingRecommendation && (
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] font-extrabold border ${
                          detail.finding.copilotAnalysisDoc.patchingRecommendation ===
                          'PRIORITIZE_IMMEDIATELY'
                            ? 'bg-red-950 text-red-200 border-red-500/50'
                            : detail.finding.copilotAnalysisDoc.patchingRecommendation ===
                                'SAFE_TO_DELAY'
                              ? 'bg-emerald-950 text-emerald-200 border-emerald-500/50'
                              : 'bg-amber-950 text-amber-200 border-amber-500/50'
                        }`}
                      >
                        {detail.finding.copilotAnalysisDoc.patchingRecommendation}
                      </span>
                    )}
                  </div>
                  <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
                    <div className="p-2 rounded bg-slate-950 border border-slate-800">
                      pathsNotUsed:{' '}
                      <b className="text-emerald-300 font-bold">
                        {String(detail.finding.copilotAnalysisDoc.pathsNotUsed)}
                      </b>
                    </div>
                    <div className="p-2 rounded bg-slate-950 border border-slate-800">
                      pathNotExposed:{' '}
                      <b className="text-emerald-300 font-bold">
                        {String(
                          detail.finding.copilotAnalysisDoc.pathNotExposed
                        )}
                      </b>
                    </div>
                    <div className="p-2 rounded bg-slate-950 border border-slate-800">
                      aiRiskModifier:{' '}
                      <b className="text-indigo-200 font-bold">
                        -
                        {detail.finding.copilotAnalysisDoc.aiRiskModifier.toFixed(
                          2
                        )}
                      </b>
                    </div>
                  </div>
                  <div className="text-slate-200">
                    <b className="text-white">Exposure Analysis:</b>{' '}
                    {detail.finding.copilotAnalysisDoc.exposureAnalysis}
                  </div>
                  {detail.finding.copilotAnalysisDoc.unusedSymbols.length > 0 && (
                    <div className="text-slate-300">
                      <b className="text-white">Unused Vulnerable Symbols:</b>{' '}
                      <span className="font-mono text-[11px]">
                        {detail.finding.copilotAnalysisDoc.unusedSymbols.join(', ')}
                      </span>
                    </div>
                  )}
                  <div>
                    <b className="text-white">
                      Structured Mitigating Factors:
                    </b>
                    <ul className="list-disc list-inside text-slate-300 mt-1 space-y-0.5">
                      {detail.finding.copilotAnalysisDoc.mitigatingFactors.map(
                        (f, idx) => (
                          <li key={idx}>{f}</li>
                        )
                      )}
                    </ul>
                  </div>
                  {detail.finding.copilotAnalysisDoc.filesInspected &&
                    detail.finding.copilotAnalysisDoc.filesInspected.length > 0 && (
                      <div className="text-[11px] text-slate-400 font-mono pt-1 border-t border-slate-800">
                        Files Inspected:{' '}
                        <span className="text-slate-300">
                          {detail.finding.copilotAnalysisDoc.filesInspected.join(', ')}
                        </span>
                      </div>
                    )}
                </div>
              ) : (
                <div className="text-slate-300 italic font-medium">
                  No Copilot True-Risk document generated yet for this finding.
                </div>
              )}
            </div>

            {/* Waivers & Ignore Governance */}
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
              <div className="font-bold text-white">
                Governance Waivers & Exceptions
              </div>
              {detail.waivers.map((w) => (
                <div
                  key={w.id}
                  className="p-2 rounded bg-slate-900 border border-slate-800 text-slate-200 font-medium"
                >
                  <b className="text-white">Approved by {w.approvedBy}:</b> {w.reason} (Expires:{' '}
                  {w.expiresAt.slice(0, 10)})
                </div>
              ))}
              <div className="flex gap-2">
                <input
                  type="text"
                  value={waiverReason}
                  onChange={(e) => setWaiverReason(e.target.value)}
                  placeholder="Enter compensating control justification for 30-day waiver..."
                  className="flex-1 rounded bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-slate-100"
                />
                <button
                  type="button"
                  disabled={busyAction === 'waiver'}
                  onClick={handleAddWaiver}
                  className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 text-white font-bold"
                >
                  Grant Waiver
                </button>
              </div>
            </div>

            {/* Audit Comments */}
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
              <div className="font-bold text-white">
                Engineering Discussions & Comments ({detail.comments.length})
              </div>
              <div className="space-y-1.5">
                {detail.comments.map((c) => (
                  <div
                    key={c.id}
                    className="p-2 rounded bg-slate-900 border border-slate-800"
                  >
                    <div className="text-[10px] text-indigo-200 font-bold">
                      {c.author} • {c.createdAt.slice(0, 19).replace('T', ' ')}
                    </div>
                    <div className="text-slate-100 mt-0.5">{c.body}</div>
                  </div>
                ))}
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={commentText}
                  onChange={(e) => setCommentText(e.target.value)}
                  placeholder="Add triage note or discussion comment..."
                  className="flex-1 rounded bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-slate-100"
                />
                <button
                  type="button"
                  disabled={busyAction === 'comment'}
                  onClick={handleAddComment}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-100 font-bold border border-slate-700"
                >
                  Post Comment
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
