import type { CopilotStructuredAnalysis } from '../../../packages/shared/src/index.ts';
import type { BlastSurfaceStore } from '../db/store.ts';
import type { GitHubOctokitClientLike } from '../patcher/remediation-orchestrator.ts';

export class CopilotOrgNotEnabledError extends Error {
  public readonly code = 'COPILOT_ORG_NOT_ENABLED';
  public readonly statusCode = 422;

  constructor(orgLogin: string) {
    super(
      `GitHub Copilot is not enabled or lacks active seat billing for organization '${orgLogin}'. Enable GitHub Copilot at the organization level to run True-Risk AI evaluation.`
    );
    this.name = 'CopilotOrgNotEnabledError';
  }
}

export class CopilotCooldownActiveError extends Error {
  public readonly code = 'COPILOT_COOLDOWN_ACTIVE';
  public readonly statusCode = 429;

  constructor(daysRemaining: number, cooldownDays: number) {
    super(
      `Automated AI True-Risk evaluation skipped to conserve organization Copilot token spend (${daysRemaining} day(s) remaining in ${cooldownDays}-day cooldown window; invoke manually to override).`
    );
    this.name = 'CopilotCooldownActiveError';
  }
}

export class CopilotApiError extends Error {
  public readonly code = 'COPILOT_API_ERROR';
  public readonly statusCode: number;

  constructor(message: string, statusCode = 502) {
    super(message);
    this.name = 'CopilotApiError';
    this.statusCode = statusCode;
  }
}

interface RepoCodeSnippet {
  path: string;
  snippet: string;
  reason: string;
}

interface RepoCodeContext {
  effectiveGitRef: string;
  filesInspected: string[];
  snippets: RepoCodeSnippet[];
  repoTreeSample: string[];
  codeSearchTotalCount: number | null;
  dependencyChainDescription: string;
  searchKeywords: string[];
}

interface CopilotLlmJsonResult {
  pathsNotUsed: boolean;
  unusedSymbols: string[];
  pathNotExposed: boolean;
  exposureAnalysis: string;
  mitigatingFactors: string[];
  aiRiskModifier: number;
  patchingRecommendation: 'PRIORITIZE_IMMEDIATELY' | 'NORMAL_SLA' | 'SAFE_TO_DELAY';
  filesInspected?: string[];
}

function isRealGitHubToken(token: string | undefined): token is string {
  return Boolean(
    token &&
      token.trim().length > 0 &&
      !token.startsWith('demo-token-')
  );
}

function githubHeaders(token: string): Record<string, string> {
  return {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'BlastSurface-CopilotAnalyzer',
  };
}

function extractRelevantLines(
  content: string,
  keywords: string[],
  maxChars = 3200
): string {
  if (content.length <= maxChars) return content;
  const lines = content.split('\n');
  const lowerKeys = keywords
    .map((k) => k.trim().toLowerCase())
    .filter((k) => k.length >= 2);
  const hitIndices: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    const lineLower = lines[i]!.toLowerCase();
    if (lowerKeys.some((k) => lineLower.includes(k))) {
      hitIndices.push(i);
    }
  }
  if (hitIndices.length === 0) {
    return `${content.slice(0, maxChars)}\n... [truncated]`;
  }
  const selected = new Set<number>();
  for (const idx of hitIndices.slice(0, 8)) {
    for (
      let j = Math.max(0, idx - 12);
      j <= Math.min(lines.length - 1, idx + 12);
      j++
    ) {
      selected.add(j);
    }
  }
  const sorted = Array.from(selected).sort((a, b) => a - b);
  const out: string[] = [];
  let prev = -1;
  for (const idx of sorted) {
    if (prev !== -1 && idx > prev + 1) {
      out.push('... [lines omitted] ...');
    }
    out.push(`${idx + 1}: ${lines[idx]}`);
    prev = idx;
  }
  const joined = out.join('\n');
  return joined.length > maxChars
    ? `${joined.slice(0, maxChars)}\n... [truncated]`
    : joined;
}

/**
 * Evaluates true code reachability & mitigating factors using GitHub Repository Code Inspection
 * and the GitHub Copilot API (`https://api.githubcopilot.com/chat/completions`) with full repository context.
 */
export class CopilotTrueRiskAnalyzer {
  private readonly store: BlastSurfaceStore;
  private readonly octokit: GitHubOctokitClientLike | null;

  constructor(
    storeInstance: BlastSurfaceStore,
    octokitClient: GitHubOctokitClientLike | null = null
  ) {
    this.store = storeInstance;
    this.octokit = octokitClient;
  }

  public async verifyOrgCopilotEntitlement(
    orgLogin: string,
    githubAccessToken?: string,
    isPersonalAccount = false
  ): Promise<boolean> {
    if (!this.store.orgCopilotEnabled) {
      throw new CopilotOrgNotEnabledError(orgLogin);
    }

    if (this.octokit) {
      try {
        const res = await this.octokit.request(
          'GET /orgs/{org}/copilot/billing',
          { org: orgLogin }
        );
        const seatManagement = res.data.seat_management_setting as
          | string
          | undefined;
        if (res.status >= 400 || seatManagement === 'disabled') {
          throw new CopilotOrgNotEnabledError(orgLogin);
        }
      } catch (err) {
        if (err instanceof CopilotOrgNotEnabledError) {
          throw err;
        }
        throw new CopilotOrgNotEnabledError(orgLogin);
      }
      return true;
    }

    if (isRealGitHubToken(githubAccessToken) && !isPersonalAccount) {
      try {
        const resp = await fetch(
          `https://api.github.com/orgs/${encodeURIComponent(orgLogin)}/copilot/billing`,
          { headers: githubHeaders(githubAccessToken) }
        );
        if (resp.ok) {
          const data = (await resp.json()) as {
            seat_management_setting?: string;
          };
          if (data.seat_management_setting === 'disabled') {
            throw new CopilotOrgNotEnabledError(orgLogin);
          }
        } else if (resp.status === 404) {
          throw new CopilotOrgNotEnabledError(orgLogin);
        }
      } catch (err) {
        if (err instanceof CopilotOrgNotEnabledError) {
          throw err;
        }
      }
    }

    return true;
  }

  private resolveDependencyChain(
    repositoryId: string,
    packageId: string,
    packageName: string,
    packageVersion: string
  ): {
    isDirect: boolean;
    manifestPath: string;
    chainNames: string[];
    description: string;
  } {
    const repoMaps = Array.from(this.store.dependencyMap.values()).filter(
      (dm) => dm.repositoryId === repositoryId
    );
    const targetMap = repoMaps.find((dm) => dm.packageId === packageId);
    if (!targetMap) {
      return {
        isDirect: true,
        manifestPath: 'package.json',
        chainNames: [packageName],
        description: `${packageName}@${packageVersion} (manifest: package.json)`,
      };
    }

    const chain: string[] = [`${packageName}@${packageVersion}`];
    const chainNames: string[] = [packageName];
    const visited = new Set<string>([packageId]);
    let current = targetMap;

    while (!current.isDirect && current.parentPackageId) {
      if (visited.has(current.parentPackageId)) break;
      visited.add(current.parentPackageId);
      const parentPkg = this.store.packages.get(current.parentPackageId);
      if (!parentPkg) break;
      chain.unshift(`${parentPkg.name}@${parentPkg.version}`);
      chainNames.unshift(parentPkg.name);
      const parentMap = repoMaps.find(
        (dm) => dm.packageId === current.parentPackageId
      );
      if (!parentMap) break;
      current = parentMap;
    }

    const scopeLabel = targetMap.isDirect
      ? 'Direct dependency'
      : `Transitive dependency (introduced via ${chain.join(' -> ')})`;
    return {
      isDirect: targetMap.isDirect,
      manifestPath: targetMap.manifestPath || 'package.json',
      chainNames,
      description: `${scopeLabel} [manifest: ${targetMap.manifestPath || 'package.json'}]`,
    };
  }

  private async fetchFileContent(
    owner: string,
    repo: string,
    filePath: string,
    gitRef: string,
    token: string
  ): Promise<string | null> {
    const encodedPath = filePath
      .split('/')
      .map(encodeURIComponent)
      .join('/');
    const primaryUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedPath}${gitRef ? `?ref=${encodeURIComponent(gitRef)}` : ''}`;
    let resp = await fetch(primaryUrl, { headers: githubHeaders(token) });
    if (!resp.ok && gitRef) {
      // Fallback to default branch without ?ref if gitRef was a synthetic label
      const fallbackUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedPath}`;
      resp = await fetch(fallbackUrl, { headers: githubHeaders(token) });
    }
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      content?: string;
      encoding?: string;
    };
    if (!data.content) return null;
    if (data.encoding === 'base64') {
      return Buffer.from(data.content.replace(/\n/g, ''), 'base64').toString(
        'utf8'
      );
    }
    return data.content;
  }

  private async fetchRepositoryCodeContext(params: {
    owner: string;
    repo: string;
    defaultBranch: string;
    findingGitRef: string;
    repositoryId: string;
    packageId: string;
    packageName: string;
    packageVersion: string;
    token: string;
  }): Promise<RepoCodeContext> {
    const {
      owner,
      repo,
      defaultBranch,
      findingGitRef,
      repositoryId,
      packageId,
      packageName,
      packageVersion,
      token,
    } = params;

    // Resolve real Git ref (avoid passing synthetic 'latest' to GitHub Git/Contents APIs)
    const effectiveGitRef =
      !findingGitRef || findingGitRef === 'latest'
        ? defaultBranch || 'HEAD'
        : findingGitRef;

    const depChain = this.resolveDependencyChain(
      repositoryId,
      packageId,
      packageName,
      packageVersion
    );

    // Search keywords include the vulnerable package and its direct parent package (if transitive)
    const searchKeywords = Array.from(
      new Set(
        [
          packageName,
          packageName.startsWith('@')
            ? packageName.split('/')[1] || packageName
            : packageName,
          ...depChain.chainNames,
        ].filter(Boolean)
      )
    );

    const filesInspected: string[] = [];
    const snippets: RepoCodeSnippet[] = [];
    let repoTreeSample: string[] = [];
    let allTreeFiles: string[] = [];
    let codeSearchTotalCount: number | null = null;

    const addFileIfPresent = async (filePath: string, reason: string, maxChars = 3200) => {
      if (filesInspected.includes(filePath) || filesInspected.length >= 8) return;
      const content = await this.fetchFileContent(
        owner,
        repo,
        filePath,
        effectiveGitRef,
        token
      );
      if (content !== null) {
        filesInspected.push(filePath);
        snippets.push({
          path: filePath,
          reason,
          snippet: extractRelevantLines(content, searchKeywords, maxChars),
        });
      }
    };

    // 1. Fetch repository tree first so we have the full file layout of the repo
    try {
      let treeUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(effectiveGitRef)}?recursive=1`;
      let treeResp = await fetch(treeUrl, { headers: githubHeaders(token) });
      if (!treeResp.ok && effectiveGitRef !== 'HEAD') {
        treeUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/HEAD?recursive=1`;
        treeResp = await fetch(treeUrl, { headers: githubHeaders(token) });
      }
      if (treeResp.ok) {
        const treeData = (await treeResp.json()) as {
          tree?: Array<{ path: string; type: string }>;
        };
        allTreeFiles = (treeData.tree ?? [])
          .filter((t) => t.type === 'blob')
          .map((t) => t.path);
        repoTreeSample = allTreeFiles.slice(0, 150);
      }
    } catch {
      // Continue with code search and manifest checks
    }

    // 2. Search repository code via GitHub Code Search API for package (and root parent if transitive)
    for (const queryPkg of searchKeywords.slice(0, 2)) {
      if (filesInspected.length >= 6) break;
      try {
        const searchUrl = `https://api.github.com/search/code?q=${encodeURIComponent(`${queryPkg} repo:${owner}/${repo}`)}&per_page=8`;
        const searchResp = await fetch(searchUrl, {
          headers: githubHeaders(token),
        });
        if (searchResp.ok) {
          const searchData = (await searchResp.json()) as {
            total_count?: number;
            items?: Array<{ path: string }>;
          };
          if (codeSearchTotalCount === null) {
            codeSearchTotalCount = searchData.total_count ?? 0;
          } else {
            codeSearchTotalCount += searchData.total_count ?? 0;
          }
          const items = searchData.items ?? [];
          const sortedPaths = items
            .map((i) => i.path)
            .sort((a, b) => {
              const aLock = /lock\.json$|\.lock$|yarn\.lock$/i.test(a) ? 1 : 0;
              const bLock = /lock\.json$|\.lock$|yarn\.lock$/i.test(b) ? 1 : 0;
              return aLock - bLock;
            })
            .slice(0, 5);

          for (const filePath of sortedPaths) {
            await addFileIfPresent(
              filePath,
              `Matched GitHub code search for "${queryPkg}"`
            );
          }
        }
      } catch {
        // Ignore code search error and continue to tree-based inspection
      }
    }

    // 3. Inspect manifest file(s) from the dependency record or repo tree
    const manifestCandidates = Array.from(
      new Set([
        depChain.manifestPath,
        'package.json',
        ...allTreeFiles.filter((p) =>
          /(^|\/)(package\.json|requirements\.txt|pyproject\.toml|go\.mod|Cargo\.toml|pom\.xml|Dockerfile)$/i.test(
            p
          )
        ),
      ])
    ).slice(0, 3);

    for (const manifestPath of manifestCandidates) {
      if (!manifestPath) continue;
      await addFileIfPresent(manifestPath, 'Dependency manifest / build config', 2600);
    }

    // 4. If we still have capacity, inspect key entrypoints / route / server files from the repository tree
    // so Copilot has real application code context even when the package is transitive or unindexed
    const sourceEntryCandidates = allTreeFiles
      .filter(
        (p) =>
          /\.(ts|tsx|js|jsx|mjs|py|go|rs|java|cs|rb|php)$/i.test(p) &&
          !/node_modules|dist\/|build\/|\.min\.js$/i.test(p) &&
          /(^|\/)(index|app|server|main|routes?|api|auth|middleware|security|config)\.[^/]+$/i.test(
            p
          )
      )
      .slice(0, 4);

    for (const candidate of sourceEntryCandidates) {
      if (filesInspected.length >= 7) break;
      await addFileIfPresent(candidate, 'Repository entrypoint / route / middleware inspection');
    }

    return {
      effectiveGitRef,
      filesInspected,
      snippets,
      repoTreeSample,
      codeSearchTotalCount,
      dependencyChainDescription: depChain.description,
      searchKeywords,
    };
  }

  private extractCopilotCompletionContent(rawBody: string): string | null {
    const trimmed = rawBody.trim();
    if (!trimmed) return null;

    // 1. Standard JSON response
    if (trimmed.startsWith('{')) {
      const parsed = JSON.parse(trimmed) as {
        choices?: Array<{
          message?: { content?: string };
          delta?: { content?: string };
        }>;
      };
      const content =
        parsed.choices?.[0]?.message?.content ??
        parsed.choices?.[0]?.delta?.content;
      if (content) return content;
    }

    // 2. SSE stream response (data: {...})
    if (trimmed.includes('data:')) {
      const chunks: string[] = [];
      for (const line of trimmed.split('\n')) {
        const clean = line.trim();
        if (!clean.startsWith('data:')) continue;
        const payload = clean.slice(5).trim();
        if (!payload || payload === '[DONE]') continue;
        try {
          const parsed = JSON.parse(payload) as {
            choices?: Array<{
              delta?: { content?: string };
              message?: { content?: string };
            }>;
          };
          const piece =
            parsed.choices?.[0]?.delta?.content ??
            parsed.choices?.[0]?.message?.content;
          if (piece) chunks.push(piece);
        } catch {
          // ignore malformed SSE frame
        }
      }
      if (chunks.length > 0) {
        return chunks.join('');
      }
    }

    return null;
  }

  private formatCopilotUnavailableReason(
    status: number,
    rawBody: string,
    owner: string,
    repo: string,
    model: string
  ): string {
    let upstreamMessage = rawBody.trim().slice(0, 300);
    try {
      const parsed = JSON.parse(rawBody) as {
        message?: string;
        error?: { message?: string } | string;
      };
      if (typeof parsed.message === 'string') {
        upstreamMessage = parsed.message;
      } else if (typeof parsed.error === 'string') {
        upstreamMessage = parsed.error;
      } else if (parsed.error && typeof parsed.error.message === 'string') {
        upstreamMessage = parsed.error.message;
      }
    } catch {
      // keep raw text slice
    }

    const detailSuffix = upstreamMessage
      ? ` (GitHub response: ${upstreamMessage})`
      : '';

    if (status === 401) {
      return `GitHub Copilot is unavailable (401 Unauthorized): Your GitHub access token was rejected by api.githubcopilot.com${detailSuffix}. Please sign in with GitHub again to refresh your delegated user token.`;
    }
    if (status === 403) {
      return `GitHub Copilot is unavailable (403 Forbidden) for ${owner}/${repo}${detailSuffix}. To invoke api.githubcopilot.com/chat/completions with your GitHub App user token, ensure: (1) your GitHub account has an active GitHub Copilot seat/subscription, and (2) your GitHub App has 'Copilot Chat' / 'Copilot Editor Context' user permissions enabled (or is configured as a GitHub Copilot Agent).`;
    }
    if (status === 404) {
      return `GitHub Copilot endpoint or model '${model}' was not found (404)${detailSuffix}. Verify that '${model}' is enabled in your organization's GitHub Copilot policies.`;
    }
    if (status === 422) {
      return `GitHub Copilot rejected the request (422 Unprocessable Entity)${detailSuffix}. Verify that GitHub Copilot is enabled for '${owner}' and supports model '${model}'.`;
    }
    if (status === 429) {
      return `GitHub Copilot rate limit or quota exceeded (429 Too Many Requests)${detailSuffix}. Please wait a moment before retrying.`;
    }
    return `GitHub Copilot API returned HTTP ${status}${detailSuffix}.`;
  }

  private async callGitHubCopilotWithRepoContext(params: {
    systemPrompt: string;
    userPrompt: string;
    owner: string;
    repo: string;
    githubRepoId: number;
    codeContext: RepoCodeContext;
    token: string;
  }): Promise<{ parsed: CopilotLlmJsonResult; modelUsed: string }> {
    const {
      systemPrompt,
      userPrompt,
      owner,
      repo,
      githubRepoId,
      codeContext,
      token,
    } = params;

    const model = process.env.COPILOT_MODEL || 'gpt-4o';
    const copilotUrl =
      process.env.COPILOT_API_URL ||
      'https://api.githubcopilot.com/chat/completions';

    // Construct native GitHub Copilot repository & file references so Copilot has
    // structured repository context alongside the inspected file snippets.
    const copilotReferences = [
      {
        type: 'github.repository',
        id: `${owner}/${repo}`,
        data: {
          type: 'repository',
          id: githubRepoId,
          name: repo,
          ownerLogin: owner,
          ref: codeContext.effectiveGitRef,
        },
      },
      ...codeContext.snippets.map((s) => ({
        type: 'github.file',
        id: `${owner}/${repo}/${s.path}`,
        data: {
          path: s.path,
          ref: codeContext.effectiveGitRef,
          content: s.snippet,
        },
      })),
    ];

    const requestBody = JSON.stringify({
      model,
      temperature: 0.1,
      stream: false,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: systemPrompt },
        {
          role: 'user',
          content: userPrompt,
          copilot_references: copilotReferences,
        },
      ],
    });

    // Try standard GitHub App Copilot Extension headers first; if rejected with 400/403,
    // also attempt with Copilot-Integration-Id header for IDE-scoped Copilot tokens.
    const headerProfiles: Array<Record<string, string>> = [
      {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'BlastSurface-CopilotAnalyzer/1.0.0',
      },
      {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'Copilot-Integration-Id':
          process.env.COPILOT_INTEGRATION_ID || 'vscode-chat',
        'Editor-Version': 'vscode/1.98.0',
        'OpenAI-Intent': 'conversation-panel',
        'User-Agent': 'BlastSurface-CopilotAnalyzer/1.0.0',
      },
    ];

    let lastStatus = 502;
    let lastErrorBody = '';

    for (const headers of headerProfiles) {
      let resp: Response;
      try {
        resp = await fetch(copilotUrl, {
          method: 'POST',
          headers,
          body: requestBody,
        });
      } catch (err) {
        throw new CopilotApiError(
          `GitHub Copilot is unreachable at ${copilotUrl}: ${err instanceof Error ? err.message : String(err)}`,
          502
        );
      }

      const rawBody = await resp.text();
      if (resp.ok) {
        let content: string | null = null;
        try {
          content = this.extractCopilotCompletionContent(rawBody);
        } catch (parseErr) {
          throw new CopilotApiError(
            `GitHub Copilot returned an unreadable response payload (${parseErr instanceof Error ? parseErr.message : String(parseErr)}): ${rawBody.slice(0, 200)}`,
            502
          );
        }

        if (!content) {
          throw new CopilotApiError(
            `GitHub Copilot returned HTTP ${resp.status} but no completion choices were present in the response: ${rawBody.slice(0, 200)}`,
            502
          );
        }

        return {
          parsed: this.parseLlmJson(content),
          modelUsed: `GitHub Copilot (${model})`,
        };
      }

      lastStatus = resp.status;
      lastErrorBody = rawBody;

      // Only retry with second header profile on 400/403
      if (resp.status !== 400 && resp.status !== 403) {
        break;
      }
    }

    throw new CopilotApiError(
      this.formatCopilotUnavailableReason(
        lastStatus,
        lastErrorBody,
        owner,
        repo,
        model
      ),
      lastStatus >= 400 && lastStatus < 600 ? lastStatus : 502
    );
  }

  private parseLlmJson(rawContent: string): CopilotLlmJsonResult {
    const cleaned = rawContent
      .replace(/^```json\s*/i, '')
      .replace(/^```\s*/i, '')
      .replace(/\s*```$/i, '')
      .trim();
    const firstBrace = cleaned.indexOf('{');
    const lastBrace = cleaned.lastIndexOf('}');
    const jsonSlice =
      firstBrace !== -1 && lastBrace > firstBrace
        ? cleaned.slice(firstBrace, lastBrace + 1)
        : cleaned;
    const parsed = JSON.parse(jsonSlice) as Partial<CopilotLlmJsonResult>;

    const pathsNotUsed = Boolean(parsed.pathsNotUsed);
    const pathNotExposed = Boolean(parsed.pathNotExposed);
    const unusedSymbols = Array.isArray(parsed.unusedSymbols)
      ? parsed.unusedSymbols.map((s) => String(s))
      : [];
    const mitigatingFactors = Array.isArray(parsed.mitigatingFactors)
      ? parsed.mitigatingFactors.map((m) => String(m))
      : [];
    const exposureAnalysis =
      typeof parsed.exposureAnalysis === 'string' &&
      parsed.exposureAnalysis.trim().length > 0
        ? parsed.exposureAnalysis.trim()
        : 'Copilot completed code inspection without additional exposure notes.';
    const rawModifier =
      typeof parsed.aiRiskModifier === 'number' &&
      !Number.isNaN(parsed.aiRiskModifier)
        ? parsed.aiRiskModifier
        : pathsNotUsed && pathNotExposed
          ? 1.5
          : pathNotExposed || pathsNotUsed
            ? 0.8
            : 0.0;
    const aiRiskModifier = Number(
      Math.min(2.0, Math.max(0.0, rawModifier)).toFixed(2)
    );
    const patchingRecommendation =
      parsed.patchingRecommendation === 'PRIORITIZE_IMMEDIATELY' ||
      parsed.patchingRecommendation === 'SAFE_TO_DELAY' ||
      parsed.patchingRecommendation === 'NORMAL_SLA'
        ? parsed.patchingRecommendation
        : aiRiskModifier >= 1.2
          ? 'SAFE_TO_DELAY'
          : aiRiskModifier === 0
            ? 'PRIORITIZE_IMMEDIATELY'
            : 'NORMAL_SLA';

    return {
      pathsNotUsed,
      unusedSymbols,
      pathNotExposed,
      exposureAnalysis,
      mitigatingFactors,
      aiRiskModifier,
      patchingRecommendation,
      filesInspected: Array.isArray(parsed.filesInspected)
        ? parsed.filesInspected.map((f) => String(f))
        : undefined,
    };
  }

  public async analyzeFinding(params: {
    findingId: string;
    manualInvocation: boolean;
    githubAccessToken?: string;
    isPersonalAccount?: boolean;
    customOverride?: Partial<
      Pick<
        CopilotStructuredAnalysis,
        | 'pathsNotUsed'
        | 'unusedSymbols'
        | 'pathNotExposed'
        | 'exposureAnalysis'
        | 'mitigatingFactors'
        | 'aiRiskModifier'
        | 'patchingRecommendation'
      >
    >;
  }): Promise<CopilotStructuredAnalysis> {
    const finding = this.store.findings.get(params.findingId);
    if (!finding) {
      throw new Error(`Finding not found: ${params.findingId}`);
    }
    const repo = this.store.repositories.get(finding.repositoryId)!;
    const product = this.store.products.get(repo.productId)!;
    const pkg = this.store.packages.get(finding.packageId)!;
    const vuln = this.store.vulnerabilities.get(finding.vulnerabilityId)!;
    const pkgVuln = Array.from(
      this.store.packageVulnerabilities.values()
    ).find(
      (pv) =>
        pv.packageId === pkg.id && pv.vulnerabilityId === vuln.id
    );

    // 1. Verify Organization Copilot Entitlement (errors out if not enabled)
    await this.verifyOrgCopilotEntitlement(
      repo.owner,
      params.githubAccessToken,
      params.isPersonalAccount ?? false
    );

    // 2. Enforce Token Spend Guardrail: only evaluate after long gap OR manual invocation
    if (!params.manualInvocation && finding.lastCopilotEvaluatedAt) {
      const elapsedDays =
        (Date.now() - finding.lastCopilotEvaluatedAt.getTime()) /
        (24 * 60 * 60 * 1000);
      if (elapsedDays < product.copilotCooldownDays) {
        const remaining = Math.ceil(product.copilotCooldownDays - elapsedDays);
        throw new CopilotCooldownActiveError(
          remaining,
          product.copilotCooldownDays
        );
      }
    }

    let pathsNotUsed: boolean;
    let unusedSymbols: string[];
    let pathNotExposed: boolean;
    let exposureAnalysis: string;
    let mitigatingFactors: string[];
    let aiRiskModifier: number;
    let patchingRecommendation:
      | 'PRIORITIZE_IMMEDIATELY'
      | 'NORMAL_SLA'
      | 'SAFE_TO_DELAY';
    let filesInspected: string[] = [];
    let modelUsed = 'Demo / Override';

    // 3. When a real GitHub token is present and no test customOverride is passed,
    // inspect actual repository code via GitHub API and invoke GitHub Copilot with full repo context.
    if (isRealGitHubToken(params.githubAccessToken) && !params.customOverride) {
      const codeCtx = await this.fetchRepositoryCodeContext({
        owner: repo.owner,
        repo: repo.name,
        defaultBranch: repo.defaultBranch || 'main',
        findingGitRef: finding.gitRef,
        repositoryId: repo.id,
        packageId: pkg.id,
        packageName: pkg.name,
        packageVersion: pkg.version,
        token: params.githubAccessToken,
      });
      filesInspected = codeCtx.filesInspected;

      const mitigationCfg = product.defaultMitigationConfig;
      const systemPrompt = [
        'You are an expert Application Security Engineer embedded in GitHub Copilot.',
        'You are given the repository context (`copilot_references`), dependency chain, file tree, and source code snippets from the repository.',
        'Your task is to determine whether the vulnerability is actually reachable/exploitable in this codebase and provide concrete, code-level mitigation details so the engineering team can decide whether to prioritize patching immediately or safely delay patching.',
        'Respond ONLY with valid JSON matching this exact schema:',
        '{',
        '  "pathsNotUsed": boolean,',
        '  "unusedSymbols": string[],',
        '  "pathNotExposed": boolean,',
        '  "exposureAnalysis": string,',
        '  "mitigatingFactors": string[],',
        '  "aiRiskModifier": number (between 0.0 and 2.0; 0.0 if vulnerable path is actively used & exposed, 0.5-1.0 if partially mitigated, 1.2-2.0 if vulnerable code path is unused or unreachable),',
        '  "patchingRecommendation": "PRIORITIZE_IMMEDIATELY" | "NORMAL_SLA" | "SAFE_TO_DELAY"',
        '}',
        'Cite exact file paths, imports, functions, or transitive dependency boundaries from the inspected repository files.',
      ].join('\n');

      const snippetsBlock =
        codeCtx.snippets.length > 0
          ? codeCtx.snippets
              .map(
                (s) =>
                  `--- FILE: ${s.path} (${s.reason}) ---\n${s.snippet}`
              )
              .join('\n\n')
          : 'No matching source files or manifests could be retrieved from the repository.';

      const userPrompt = [
        `Repository: ${repo.owner}/${repo.name} (branch/ref: ${codeCtx.effectiveGitRef})`,
        `Product: ${product.name}`,
        `Deployment Context: Environment=${mitigationCfg?.environment ?? 'PRODUCTION'}, NetworkExposure=${mitigationCfg?.networkExposure ?? 'PUBLIC_INTERNET'}, WAF=${mitigationCfg?.wafProvider ?? 'NONE'}, RuntimeHardening=${(mitigationCfg?.runtimeHardening ?? []).join(',') || 'NONE'}`,
        `Vulnerable Package: ${pkg.name}@${pkg.version} (${pkg.ecosystem})`,
        `Dependency Relationship in Repo: ${codeCtx.dependencyChainDescription}`,
        `Minimal Fixed Version: ${pkgVuln?.fixedVersion ?? 'None available'}`,
        `Vulnerability: ${vuln.id} (Aliases: ${vuln.aliases.join(', ') || 'None'})`,
        `CVSS: ${vuln.cvssBaseScore} (${vuln.attackVector}), EPSS: ${vuln.epssProbability}, CISA KEV: ${vuln.inCisaKev}`,
        `Summary: ${vuln.summary}`,
        `Details: ${vuln.details.slice(0, 1800)}`,
        `GitHub Code Search Hits for [${codeCtx.searchKeywords.join(', ')}]: ${codeCtx.codeSearchTotalCount ?? 'not indexed / 0'}`,
        `Repository File Tree (${codeCtx.repoTreeSample.length} paths): ${codeCtx.repoTreeSample.slice(0, 80).join(', ')}`,
        '',
        '=== INSPECTED REPOSITORY FILES ===',
        snippetsBlock,
      ].join('\n');

      const llmRes = await this.callGitHubCopilotWithRepoContext({
        systemPrompt,
        userPrompt,
        owner: repo.owner,
        repo: repo.name,
        githubRepoId: repo.githubId,
        codeContext: codeCtx,
        token: params.githubAccessToken,
      });

      modelUsed = llmRes.modelUsed;
      pathsNotUsed = llmRes.parsed.pathsNotUsed;
      unusedSymbols = llmRes.parsed.unusedSymbols;
      pathNotExposed = llmRes.parsed.pathNotExposed;
      exposureAnalysis = llmRes.parsed.exposureAnalysis;
      mitigatingFactors = llmRes.parsed.mitigatingFactors;
      aiRiskModifier = llmRes.parsed.aiRiskModifier;
      patchingRecommendation = llmRes.parsed.patchingRecommendation;
      if (
        llmRes.parsed.filesInspected &&
        llmRes.parsed.filesInspected.length > 0 &&
        filesInspected.length === 0
      ) {
        filesInspected = llmRes.parsed.filesInspected;
      }
    } else {
      // Demo mode or explicit unit-test customOverride
      pathsNotUsed = params.customOverride?.pathsNotUsed ?? false;
      unusedSymbols = params.customOverride?.unusedSymbols ?? [
        `${pkg.name}.unsafeParse`,
        `${pkg.name}.loadUntrustedStream`,
      ];
      pathNotExposed = params.customOverride?.pathNotExposed ?? true;
      exposureAnalysis =
        params.customOverride?.exposureAnalysis ??
        `[Demo Mode] In ${repo.owner}/${repo.name}, ${pkg.name}@${pkg.version} is invoked only behind authenticated internal service handlers and does not accept raw unvalidated payloads from public routes.`;
      mitigatingFactors = params.customOverride?.mitigatingFactors ?? [
        `[Demo Mode] Strict schema validation executes prior to ${pkg.name} invocation`,
        `[Demo Mode] Vulnerable method exports (${unusedSymbols.join(', ')}) are not imported in AST call-graph`,
        `[Demo Mode] Internal service route is not exposed on public API gateway`,
      ];

      const defaultModifier =
        pathsNotUsed && pathNotExposed
          ? 1.5
          : pathNotExposed || pathsNotUsed
            ? 0.9
            : 0.35;

      aiRiskModifier = Number(
        Math.min(
          2.0,
          Math.max(
            0.0,
            params.customOverride?.aiRiskModifier ?? defaultModifier
          )
        ).toFixed(2)
      );
      patchingRecommendation =
        params.customOverride?.patchingRecommendation ??
        (aiRiskModifier >= 1.2
          ? 'SAFE_TO_DELAY'
          : aiRiskModifier === 0
            ? 'PRIORITIZE_IMMEDIATELY'
            : 'NORMAL_SLA');
    }

    const evaluatedAtIso = new Date().toISOString();
    const markdownDocument = [
      `# GitHub Copilot Structured True-Risk Analysis`,
      `- **Organization:** \`${repo.owner}\` (Copilot Entitlement Verified)`,
      `- **Repository:** \`${repo.owner}/${repo.name}\` (\`${product.name}\`)`,
      `- **Vulnerability:** \`${vuln.id}\` in \`${pkg.name}@${pkg.version}\``,
      `- **Analyzer:** \`${modelUsed}\``,
      `- **Patching Recommendation:** \`${patchingRecommendation}\``,
      `- **Files Inspected:** ${filesInspected.length > 0 ? filesInspected.map((f) => `\`${f}\``).join(', ') : 'None (Demo/Override)'}`,
      `- **Evaluated At:** \`${evaluatedAtIso}\` (${params.manualInvocation ? 'Manual Trigger' : 'Scheduled Cooldown Evaluation'})`,
      ``,
      `## Structured Findings`,
      `- **Paths Not Used (\`pathsNotUsed\`):** \`${pathsNotUsed}\``,
      `  - Unused Vulnerable Symbols: ${unusedSymbols.length > 0 ? unusedSymbols.map((s) => `\`${s}\``).join(', ') : 'None reported'}`,
      `- **Path Not Exposed (\`pathNotExposed\`):** \`${pathNotExposed}\``,
      `  - Reachability Assessment: ${exposureAnalysis}`,
      `- **Code-Level Mitigating Factors (\`mitigatingFactors\`):**`,
      ...mitigatingFactors.map((m) => `  - ${m}`),
      `- **Recommended AI Risk Deduction (\`aiRiskModifier\`):** \`-${aiRiskModifier.toFixed(2)}\``,
    ].join('\n');

    const analysisDoc: CopilotStructuredAnalysis = {
      evaluatedAt: evaluatedAtIso,
      orgLogin: repo.owner,
      orgCopilotVerified: true,
      pathsNotUsed,
      unusedSymbols,
      pathNotExposed,
      exposureAnalysis,
      mitigatingFactors,
      aiRiskModifier,
      markdownDocument,
      patchingRecommendation,
      filesInspected,
      modelUsed,
    };

    finding.copilotAnalysisDoc = analysisDoc;
    finding.lastCopilotEvaluatedAt = new Date();
    this.store.findings.set(finding.id, finding);

    return analysisDoc;
  }
}
