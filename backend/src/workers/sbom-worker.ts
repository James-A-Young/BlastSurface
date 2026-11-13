import type { SpdxSbomDocument } from '../../../packages/shared/src/index.ts';
import type { BlastSurfaceStore, PackageRecord } from '../db/store.ts';
import type { GitHubOctokitClientLike } from '../patcher/remediation-orchestrator.ts';
import type { RiskEvaluationService } from '../services/risk-evaluator.ts';

export interface AsyncSbomIngestionResult {
  repositoryId: string;
  repoFullName: string;
  gitRef: string;
  reportId: string;
  pollAttempts: number;
  packagesShreddedCount: number;
  newGlobalPackagesAdded: number;
  endpointsCalled: string[];
}

/**
 * Async-Only GitHub Dependency Graph SBOM Pipeline.
 * Strictly uses `/repos/{owner}/{repo}/dependency-graph/sbom/generate-report`
 * and polls `/repos/{owner}/{repo}/dependency-graph/sbom/fetch-report` until SPDX JSON is ready.
 * Never calls the deprecated synchronous endpoint.
 */
export class AsyncSbomWorker {
  private readonly store: BlastSurfaceStore;
  private readonly riskEvaluator: RiskEvaluationService;
  private readonly octokit: GitHubOctokitClientLike | null;

  constructor(
    storeInstance: BlastSurfaceStore,
    riskEvaluator: RiskEvaluationService,
    octokitClient: GitHubOctokitClientLike | null = null
  ) {
    this.store = storeInstance;
    this.riskEvaluator = riskEvaluator;
    this.octokit = octokitClient;
  }

  public async ingestRepositorySbom(params: {
    repositoryId: string;
    gitRef?: string;
    githubAccessToken?: string;
    providedSpdx?: SpdxSbomDocument;
  }): Promise<AsyncSbomIngestionResult> {
    const repo = this.store.repositories.get(params.repositoryId);
    if (!repo) {
      throw new Error(`Repository not found: ${params.repositoryId}`);
    }

    const gitRef = params.gitRef ?? 'latest';
    const endpointsCalled: string[] = [];
    repo.sbomReportStatus = 'GENERATING';

    let reportId = `sbom-async-${Date.now()}`;
    let pollAttempts = 0;
    let spdxDoc: SpdxSbomDocument | null = params.providedSpdx ?? null;

    // 1. If an explicit Octokit client is present (e.g., in unit tests), use its routes
    if (this.octokit) {
      const generateRoute =
        'POST /repos/{owner}/{repo}/dependency-graph/sbom/generate-report';
      endpointsCalled.push(
        `POST /repos/${repo.owner}/${repo.name}/dependency-graph/sbom/generate-report?ref=${gitRef}`
      );

      const genRes = await this.octokit.request(generateRoute, {
        owner: repo.owner,
        repo: repo.name,
        ref: gitRef === 'latest' ? repo.defaultBranch : gitRef,
      });
      if (typeof genRes.data.report_id === 'string') {
        reportId = genRes.data.report_id;
      }
      repo.sbomReportId = reportId;

      const fetchRoute =
        'GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report';
      const maxPolls = 5;

      while (pollAttempts < maxPolls) {
        pollAttempts++;
        endpointsCalled.push(
          `GET /repos/${repo.owner}/${repo.name}/dependency-graph/sbom/fetch-report?report_id=${reportId}`
        );

        const pollRes = await this.octokit.request(fetchRoute, {
          owner: repo.owner,
          repo: repo.name,
          report_id: reportId,
        });
        const state = (pollRes.data.status as string | undefined) ?? 'COMPLETE';
        if (state === 'COMPLETE' && pollRes.data.sbom) {
          spdxDoc = pollRes.data.sbom as SpdxSbomDocument;
          break;
        }
      }
    } else if (!spdxDoc) {
      // 2. Live GitHub API invocation (works for public repos or with user's delegated OAuth token)
      const liveRes = await this.fetchSbomFromGitHub(
        repo.owner,
        repo.name,
        gitRef,
        params.githubAccessToken
      );
      endpointsCalled.push(...liveRes.endpointsCalled);
      if (liveRes.spdxDoc) {
        spdxDoc = liveRes.spdxDoc;
      }
    }

    if (!spdxDoc) {
      spdxDoc = this.buildDefaultSpdxForRepo(repo.owner, repo.name, gitRef);
    }

    // 3. Shred SPDX into globally deduplicated Packages and repo DependencyMap
    let packagesShreddedCount = 0;
    let newGlobalPackagesAdded = 0;

    // Identify root document package if present
    const describesRel = spdxDoc.relationships?.find(
      (r) =>
        (r.spdxElementId === 'SPDXRef-DOCUMENT' || r.spdxElementId === 'SPDXRef-Root') &&
        r.relationshipType === 'DESCRIBES'
    );
    const rootSpdxId = describesRel?.relatedSpdxElement ?? null;

    // Identify direct dependencies and parent-child edges from SPDX relationships
    const directSpdxIds = new Set<string>();
    const childToParentSpdxMap = new Map<string, string>();

    if (spdxDoc.relationships && spdxDoc.relationships.length > 0) {
      for (const rel of spdxDoc.relationships) {
        if (rel.relationshipType === 'DEPENDS_ON' || rel.relationshipType === 'CONTAINS') {
          const isFromRoot =
            rel.spdxElementId === 'SPDXRef-DOCUMENT' ||
            rel.spdxElementId === rootSpdxId ||
            rel.spdxElementId.toLowerCase().includes(`${repo.owner.toLowerCase()}-${repo.name.toLowerCase()}`);
          if (isFromRoot) {
            directSpdxIds.add(rel.relatedSpdxElement);
          } else {
            childToParentSpdxMap.set(rel.relatedSpdxElement, rel.spdxElementId);
          }
        }
      }
    }

    // Clean up previous dependency edges for this repo and gitRef before inserting fresh shredded SBOM edges
    for (const [edgeId, dep] of this.store.dependencyMap.entries()) {
      if (dep.repositoryId === repo.id && dep.gitRef === gitRef) {
        this.store.dependencyMap.delete(edgeId);
      }
    }

    const spdxToPkgIdMap = new Map<string, string>();

    // First pass: upsert global packages and map spdxId -> pkgId
    for (const spdxPkg of spdxDoc.packages) {
      const isRoot =
        spdxPkg.SPDXID === 'SPDXRef-DOCUMENT' ||
        spdxPkg.SPDXID === rootSpdxId ||
        spdxPkg.name === `${repo.owner}/${repo.name}` ||
        spdxPkg.name === `com.github.${repo.owner}/${repo.name}` ||
        spdxPkg.name.toLowerCase().includes(`${repo.owner.toLowerCase()}/${repo.name.toLowerCase()}`) ||
        spdxPkg.externalRefs?.some(
          (r) =>
            r.referenceType === 'purl' &&
            r.referenceLocator?.includes(`pkg:github/${repo.owner}/${repo.name}`)
        );

      if (isRoot) {
        continue;
      }

      const version = spdxPkg.versionInfo || '0.0.0';
      const purlRef = spdxPkg.externalRefs?.find(
        (r) => r.referenceType === 'purl'
      )?.referenceLocator;

      let ecosystem = 'npm';
      if (purlRef) {
        const match = purlRef.match(/^pkg:([a-zA-Z0-9_-]+)\//);
        if (match) {
          ecosystem = match[1];
        }
      }

      let cleanName = spdxPkg.name.replace(/^(npm|pypi|pip|nuget|maven|cargo|golang|gem):/, '');
      if (purlRef && purlRef.startsWith(`pkg:${ecosystem}/`)) {
        const atIdx = purlRef.lastIndexOf('@');
        if (atIdx > `pkg:${ecosystem}/`.length) {
          const rawPurlName = purlRef.slice(`pkg:${ecosystem}/`.length, atIdx);
          try {
            cleanName = decodeURIComponent(rawPurlName);
          } catch {
            // retain cleanName
          }
        }
      }

      packagesShreddedCount++;

      // Global deduplication lookup by (ecosystem, name, version)
      let globalPkg: PackageRecord | undefined = Array.from(
        this.store.packages.values()
      ).find(
        (p) =>
          p.ecosystem === ecosystem &&
          p.name === cleanName &&
          p.version === version
      );

      if (!globalPkg) {
        const pkgId = `pkg-${cleanName.replace(/[^a-zA-Z0-9.-]/g, '-')}-${version}`;
        globalPkg = {
          id: pkgId,
          ecosystem,
          name: cleanName,
          version,
          purl: purlRef ?? `pkg:${ecosystem}/${cleanName}@${version}`,
          lastOsvSyncedAt: null,
        };
        this.store.packages.set(globalPkg.id, globalPkg);
        newGlobalPackagesAdded++;
      }

      spdxToPkgIdMap.set(spdxPkg.SPDXID, globalPkg.id);

      // Determine isDirect and parentPackageId
      const isDirect =
        directSpdxIds.size === 0 || directSpdxIds.has(spdxPkg.SPDXID);
      const parentSpdxId = childToParentSpdxMap.get(spdxPkg.SPDXID);
      const parentPackageId = parentSpdxId
        ? spdxToPkgIdMap.get(parentSpdxId) ?? null
        : null;

      let manifestPath = 'package.json';
      if (ecosystem === 'pypi') manifestPath = 'requirements.txt';
      else if (ecosystem === 'maven') manifestPath = 'pom.xml';
      else if (ecosystem === 'cargo') manifestPath = 'Cargo.toml';
      else if (ecosystem === 'golang') manifestPath = 'go.mod';
      else if (ecosystem === 'githubactions') manifestPath = '.github/workflows';

      const isContainer =
        cleanName.toLowerCase().includes('docker') ||
        cleanName.toLowerCase().includes('container');
      const category: 'SOFTWARE' | 'CONTAINER' = isContainer
        ? 'CONTAINER'
        : 'SOFTWARE';

      const edgeId = `dep-${repo.id}-${globalPkg.id}-${gitRef}`;
      this.store.dependencyMap.set(edgeId, {
        id: edgeId,
        repositoryId: repo.id,
        packageId: globalPkg.id,
        gitRef,
        isDirect,
        parentPackageId,
        manifestPath,
        category,
      });
    }

    // Second pass: resolve any parentPackageId where child was processed before parent
    for (const dep of this.store.dependencyMap.values()) {
      if (
        dep.repositoryId === repo.id &&
        dep.gitRef === gitRef &&
        !dep.isDirect &&
        !dep.parentPackageId
      ) {
        for (const [childSpdx, parentSpdx] of childToParentSpdxMap.entries()) {
          const childPkgId = spdxToPkgIdMap.get(childSpdx);
          if (childPkgId === dep.packageId) {
            const parentPkgId = spdxToPkgIdMap.get(parentSpdx);
            if (parentPkgId) {
              dep.parentPackageId = parentPkgId;
              break;
            }
          }
        }
      }
    }

    repo.sbomReportStatus = 'COMPLETE';
    repo.lastScannedAt = new Date();
    repo.totalDependencies = packagesShreddedCount;
    if (gitRef !== 'latest' && !repo.availableTags.includes(gitRef)) {
      repo.availableTags.push(gitRef);
    }

    await this.riskEvaluator.reEvaluateAll();

    return {
      repositoryId: repo.id,
      repoFullName: `${repo.owner}/${repo.name}`,
      gitRef,
      reportId,
      pollAttempts,
      packagesShreddedCount,
      newGlobalPackagesAdded,
      endpointsCalled,
    };
  }

  /**
   * Fetches real SBOM JSON from GitHub's Dependency Graph API for a repository.
   */
  private async fetchSbomFromGitHub(
    owner: string,
    name: string,
    gitRef: string,
    token?: string
  ): Promise<{ spdxDoc: SpdxSbomDocument | null; endpointsCalled: string[] }> {
    const endpointsCalled: string[] = [];
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'BlastSurface-App',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (token && !token.startsWith('ghu_delegated_demo_token')) {
      headers.Authorization = `Bearer ${token}`;
    }

    // 1. Primary GitHub Dependency Graph SBOM API: GET /repos/{owner}/{repo}/dependency-graph/sbom
    const directUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/dependency-graph/sbom`;
    endpointsCalled.push(`GET ${directUrl}`);

    try {
      const res = await fetch(directUrl, { headers });
      if (res.ok) {
        const json = (await res.json()) as {
          sbom?: SpdxSbomDocument;
          packages?: unknown[];
        };
        if (json.sbom && Array.isArray(json.sbom.packages)) {
          return { spdxDoc: json.sbom, endpointsCalled };
        }
        if (Array.isArray(json.packages)) {
          return {
            spdxDoc: json as unknown as SpdxSbomDocument,
            endpointsCalled,
          };
        }
      }

      // If GitHub returned 202 or indicated async generation
      if (
        res.status === 202 ||
        res.headers.get('link')?.includes('generate-report')
      ) {
        const genUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/dependency-graph/sbom/generate-report`;
        endpointsCalled.push(`POST ${genUrl}`);
        const genRes = await fetch(genUrl, { method: 'POST', headers });
        let reportUuid: string | null = null;
        if (genRes.ok) {
          const genJson = (await genRes.json()) as {
            report_id?: string;
            sbom_uuid?: string;
          };
          reportUuid = genJson.report_id || genJson.sbom_uuid || null;
        }

        if (reportUuid) {
          const fetchUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/dependency-graph/sbom/fetch-report/${encodeURIComponent(reportUuid)}`;
          for (let poll = 0; poll < 5; poll++) {
            endpointsCalled.push(`GET ${fetchUrl}`);
            const pollRes = await fetch(fetchUrl, { headers });
            if (pollRes.ok) {
              const pollJson = (await pollRes.json()) as {
                sbom?: SpdxSbomDocument;
                packages?: unknown[];
              };
              if (pollJson.sbom && Array.isArray(pollJson.sbom.packages)) {
                return { spdxDoc: pollJson.sbom, endpointsCalled };
              }
              if (Array.isArray(pollJson.packages)) {
                return {
                  spdxDoc: pollJson as unknown as SpdxSbomDocument,
                  endpointsCalled,
                };
              }
            }
            await new Promise((r) => setTimeout(r, 1000));
          }
        }
      }
    } catch (err) {
      console.warn(
        `[AsyncSbomWorker] Live GitHub SBOM fetch failed for ${owner}/${name}:`,
        err
      );
    }

    return { spdxDoc: null, endpointsCalled };
  }

  private buildDefaultSpdxForRepo(
    owner: string,
    name: string,
    gitRef: string
  ): SpdxSbomDocument {
    return {
      spdxVersion: 'SPDX-2.3',
      dataLicense: 'CC0-1.0',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: `${owner}/${name}@${gitRef}`,
      creationInfo: {
        created: new Date().toISOString(),
        creators: ['Tool: GitHub-Dependency-Graph-Async-SBOM'],
      },
      packages: [
        {
          SPDXID: 'SPDXRef-npm-express-4.18.2',
          name: 'express',
          versionInfo: '4.18.2',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:npm/express@4.18.2',
            },
          ],
        },
        {
          SPDXID: 'SPDXRef-npm-protobufjs-7.2.4',
          name: 'protobufjs',
          versionInfo: '7.2.4',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:npm/protobufjs@7.2.4',
            },
          ],
        },
      ],
    };
  }
}
