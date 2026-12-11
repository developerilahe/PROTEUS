import { useCallback, useEffect, useRef, useState } from 'react';
import { Check, Copy, Sparkles } from 'lucide-react';
import { readCsrfToken } from '../../api/auth.ts';
import { apiFetch, resolveApiUrl } from '../../api/client.ts';
import { useOrganizations } from '../../app/organizations/OrganizationProvider.tsx';
import { ReportDownloads } from '../../app/pages/IntegrationSettings.tsx';
import type {
  AiContextSource,
  AiOperationResponseDto,
  ClusterDto,
  FindingDto,
  ScanResultsDto,
} from '../../types/proteus-api.ts';
import {
  DIE10_ASSESSMENT_SCOPE_NOTE,
  DIE10_SHADOW_LABEL,
  HISTORICAL_INTELLIGENCE_SCOPE_NOTE,
  INTELLIGENCE_SCOPE_NOTE,
  RELATIONSHIP_NONE_RECORDED,
  RELATIONSHIP_SCOPE_NOTE,
  attributionNotice,
  buildHistoricalIntelligence,
  buildIntelligenceCategories,
  buildRelationshipWorkspace,
  buildUnifiedAssessment,
  describeDnaMatch,
  describeEvidenceAvailability,
  describeOwnershipContext,
  edgesForEntity,
  filterRelationshipGraph,
  formatEvidenceProvenanceBadge,
  findingStatusLabel,
  formatObservedWindow,
  formatRelationshipCategory,
  layoutRelationshipGraph,
  presentRelationshipValue,
  relationshipEvidenceRows,
} from '../../lib/presentation.ts';
import { CASE_ENDPOINTS } from '../../lib/cases.ts';
import { DomainAiPanel } from '../DomainAiPanel.tsx';
import { RiskTrendChart } from './RiskTrendChart.tsx';
import {
  DomainWithConfusables,
  describeDnsFreshness,
  describeTlsFreshness,
  describeVerification,
  formatPrimaryTier,
  formatPrimaryTierShort,
  formatStatusLabel,
  formatTechnique,
  isLegacyAssessment,
  primaryTier,
  getPrimaryIp,
  isLiveFinding,
  safeExternalUrl,
  threatIntelEvidence,
} from './shared.tsx';

export type DossierTab =
  | 'tab-overview'
  | 'tab-assessment'
  | 'tab-ai'
  | 'tab-infra'
  | 'tab-dna'
  | 'tab-history'
  | 'tab-relationships'
  | 'tab-osint';

// Full per-domain tab set. The evidence views (Assessment, Server & DNS,
// Brand Check) are grouped behind one "Evidence" tab in the bar, but each id
// remains a real, reachable tab with its own content.
const DOSSIER_TABS: Array<[DossierTab, string]> = [
  ['tab-overview', 'Overview'],
  ['tab-assessment', 'Assessment'],
  ['tab-ai', 'AI Analyst'],
  ['tab-infra', 'Server & DNS'],
  ['tab-dna', 'Brand Check'],
  ['tab-history', 'Domain history'],
  ['tab-relationships', 'Relationships'],
  ['tab-osint', 'Actions & Links'],
];

const EVIDENCE_TABS: ReadonlyArray<DossierTab> = ['tab-assessment', 'tab-infra', 'tab-dna'];

interface DossierPaneProps {
  activeFinding: FindingDto | null;
  currentData: ScanResultsDto | null;
  currentScanId: string | null;
  scanning: boolean;
  scanError: string | null;
  dossierTab: DossierTab;
  onChangeTab: (tab: DossierTab) => void;
  onOpenTakedown: (domain: string) => void;
}

/** DIE-11: bounded relationship graph with an equivalent table/list fallback. */
/** DIE-13: additive entry point only; never changes a determination. */
function AiEntryButton({
  label,
  onAsk,
}: {
  label: string;
  onAsk: () => void;
}) {
  return (
    <button type="button" className="btn-inline-action" onClick={onAsk}>
      <Sparkles size={12} aria-hidden="true" />
      <span>{label}</span>
    </button>
  );
}

/** DIE-13 gap closure: render the operations readback when it actually exists. */
function RelationshipOperationsExplanation({ entity }: { entity: string }) {
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;
  const requestKey = `${organizationId}:${entity}`;
  const [requestedFor, setRequestedFor] = useState<string | null>(null);
  const [response, setResponse] = useState<AiOperationResponseDto | null>(null);
  const [unavailable, setUnavailable] = useState(true);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setResponse(null);
    setUnavailable(true);
    if (requestedFor !== requestKey || !entity || !organizationId) return;
    const controller = new AbortController();
    setLoading(true);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'X-Organization-Id': organizationId,
    };
    const csrf = readCsrfToken();
    if (csrf) headers['X-CSRF-Token'] = csrf;
    void (async () => {
      try {
        const res = await apiFetch(CASE_ENDPOINTS.operations, {
          method: 'POST',
          headers,
          credentials: 'include',
          signal: controller.signal,
          body: JSON.stringify({ operation: 'relationship_explanation', entity }),
        });
        if (!res.ok || controller.signal.aborted) return;
        const data = (await res.json()) as AiOperationResponseDto;
        if (controller.signal.aborted) return;
        const hasReadback = Boolean(
          data?.summary || data?.explanation || (data?.claims ?? []).length ||
          (data?.relationships ?? []).length
        );
        if (hasReadback) {
          setResponse(data);
          setUnavailable(false);
        }
      } catch {
        // A failed or empty readback stays explicitly unavailable.
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [entity, organizationId, requestKey, requestedFor]);

  const rows: Array<[string, string]> = [];
  if (response) {
    const claims = [
      ...(response.claims ?? []).map((claim) =>
        `${claim.text || RELATIONSHIP_NONE_RECORDED} · basis ${presentRelationshipValue(claim.basis)} · support ${presentRelationshipValue(claim.support_ids ?? [])}`
      ),
      ...(response.relationships ?? []).map((claim) =>
        `${claim.text || RELATIONSHIP_NONE_RECORDED} · support ${presentRelationshipValue(claim.support_ids ?? [])}`
      ),
    ];
    rows.push(
      ['Source', `${presentRelationshipValue(response.provider)} · ${presentRelationshipValue(response.model_label)} · advisory only`],
      ['Explanation', presentRelationshipValue(response.explanation ?? response.summary)],
      ['Supported claims', claims.length ? presentRelationshipValue(claims) : RELATIONSHIP_NONE_RECORDED],
      ['Unsupported claims', presentRelationshipValue(response.unsupported_claims ?? [])],
      ['Inferences', presentRelationshipValue(response.inferences ?? [])],
      ['Contradictions', presentRelationshipValue(response.contradictions ?? [])],
      ['Missing information', presentRelationshipValue(response.missing_information ?? [])],
      ['Limitations', presentRelationshipValue(response.limitations ?? [])],
      ['Next steps', presentRelationshipValue(response.next_steps ?? [])]
    );
  }

  if (unavailable) {
    return (
      <div>
        <button type="button" className="btn-inline-action" disabled={loading || !entity || !organizationId}
          onClick={() => setRequestedFor(requestKey)}>
          Load AI relationship explanation
        </button>
        <p className="quiet-note">
          {loading
            ? 'Loading operations readback…'
            : 'UNAVAILABLE — no permitted stored relationship explanation was returned by the operations readback. No explanation is inferred.'}
        </p>
      </div>
    );
  }
  return (
    <div className="data-block">
      {rows.map(([label, value]) => (
        <div className="data-row" key={label}>
          <span className="data-label">{label}</span>
          <span>{value}</span>
        </div>
      ))}
      <p className="quiet-note">
        AI-generated, advisory only. Shared infrastructure never establishes common control, ownership or attribution; no value here is a threat probability.
      </p>
    </div>
  );
}

function RelationshipsPanel({
  finding,
  findings,
  clusters,
  onAskAi,
}: {
  finding: FindingDto;
  findings: FindingDto[];
  clusters: ClusterDto[];
  onAskAi: (source: AiContextSource) => void;
}) {
  const workspace = buildRelationshipWorkspace(finding, findings, clusters);
  const [activeCategories, setActiveCategories] = useState<string[] | null>(null);
  const [hideHubs, setHideHubs] = useState(false);
  const [showHistorical, setShowHistorical] = useState(false);
  const [selectedEntity, setSelectedEntity] = useState<string | null>(null);
  const [expandedEvidence, setExpandedEvidence] = useState<string | null>(null);

  const temporalState = showHistorical ? 'HISTORICAL' : 'CURRENT';
  const graph = filterRelationshipGraph(workspace.graph, {
    categories: activeCategories,
    hideCommonHubs: hideHubs,
    temporalState,
  });
  const layout = layoutRelationshipGraph(graph);
  const evidence = relationshipEvidenceRows(finding);
  const nodes = workspace.graph.nodes ?? [];
  const inspected =
    selectedEntity && nodes.some((node) => node.entity === selectedEntity)
      ? selectedEntity
      : workspace.canonical;
  const inspectedNode = nodes.find((node) => node.entity === inspected);
  const inspectedEdges = edgesForEntity(workspace.graph, inspected).filter(
    (edge) => (edge.temporal_state ?? 'CURRENT') === temporalState
  );
  const listedNodes = workspace.related.filter(
    (node) => (node.temporal_state ?? 'CURRENT') === temporalState
  );

  const toggleCategory = (category: string) => {
    setActiveCategories((previous) => {
      const base = previous ?? workspace.categories;
      const next = base.includes(category)
        ? base.filter((item) => item !== category)
        : [...base, category];
      return next.length === 0 || next.length === workspace.categories.length ? null : next;
    });
  };

  return (
    <div className="dossier-stack">
      <section>
        <div className="section-title">Relationship investigation</div>
        <p className="quiet-note">{RELATIONSHIP_SCOPE_NOTE}</p>
        <div className="dossier-action-group" style={{ marginTop: 8 }}>
          <AiEntryButton
            label="Ask AI about relationships"
            onAsk={() => onAskAi('relationships')}
          />
        </div>
        <div className="data-block" style={{ marginTop: 12 }}>
          <div className="data-row">
            <span className="data-label">Workspace status</span>
            <span>{workspace.status}</span>
          </div>
          <div className="data-row">
            <span className="data-label">Canonical entity</span>
            <span>{workspace.canonical}</span>
          </div>
          <div className="data-row">
            <span className="data-label">Bounded graph size</span>
            <span>
              {(graph.nodes ?? []).length} of {nodes.length} related entities
            </span>
          </div>
        </div>
      </section>

      <section>
        <div className="section-title">Graph controls</div>
        <div role="group" aria-label="Relationship type filters" style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          {workspace.categories.length ? (
            workspace.categories.map((category) => {
              const active = !activeCategories || activeCategories.includes(category);
              return (
                <button
                  key={category}
                  type="button"
                  className="btn-inline-action"
                  aria-pressed={active}
                  onClick={() => toggleCategory(category)}
                >
                  {formatRelationshipCategory(category)}
                </button>
              );
            })
          ) : (
            <span className="quiet-note">No relationship types available for this entity.</span>
          )}
        </div>
        <div role="group" aria-label="Graph view options" style={{ display: 'flex', flexWrap: 'wrap', gap: 18, marginTop: 12 }}>
          <label className="quiet-note">
            <input
              type="checkbox"
              checked={hideHubs}
              onChange={(event) => setHideHubs(event.target.checked)}
            />{' '}
            Hide common infrastructure hubs
          </label>
          <label className="quiet-note">
            <input
              type="checkbox"
              checked={showHistorical}
              onChange={(event) => setShowHistorical(event.target.checked)}
            />{' '}
            Show historical relationships
          </label>
        </div>
      </section>

      <section>
        <div className="section-title">Relationship graph — {temporalState === 'HISTORICAL' ? 'historical' : 'current'}</div>
        <svg
          role="img"
          aria-label={`Relationship graph with ${(graph.nodes ?? []).length} related entities in the ${temporalState.toLowerCase()} view`}
          viewBox="0 0 360 260"
          style={{ width: '100%', maxWidth: 360, border: '1px solid var(--border)', borderRadius: 6 }}
        >
          {layout.edges.map(({ edge, fromX, fromY, toX, toY }) => (
            <line
              key={`${edge.from}-${edge.to}-${edge.category}-${edge.temporal_state ?? 'CURRENT'}`}
              x1={fromX}
              y1={fromY}
              x2={toX}
              y2={toY}
              stroke="var(--border-2)"
              strokeWidth={1}
            />
          ))}
          <circle cx={180} cy={130} r={17} fill="var(--cyan)" opacity={0.25} />
          <text x={180} y={134} textAnchor="middle" fontSize={9} fill="#f8fafc">
            {workspace.canonical.length > 14 ? `${workspace.canonical.slice(0, 13)}…` : workspace.canonical}
          </text>
          {layout.nodes.length === 0 ? (
            <text x={180} y={190} textAnchor="middle" fontSize={10} fill="var(--text-mute)">
              No relationships in this view
            </text>
          ) : (
            layout.nodes.map((node) => (
              <g
                key={node.entity}
                role="button"
                tabIndex={0}
                aria-label={`Inspect edges for ${node.entity}`}
                aria-pressed={inspected === node.entity}
                onClick={() => setSelectedEntity(node.entity)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    setSelectedEntity(node.entity);
                  }
                }}
                style={{ cursor: 'pointer' }}
              >
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={9}
                  fill={inspected === node.entity ? 'var(--cyan)' : 'var(--surface)'}
                  stroke="var(--cyan)"
                  strokeWidth={1}
                />
                <text x={node.x} y={node.y - 13} textAnchor="middle" fontSize={8} fill="var(--text-dim)">
                  {node.entity.length > 14 ? `${node.entity.slice(0, 13)}…` : node.entity}
                </text>
              </g>
            ))
          )}
        </svg>
        <p className="quiet-note">
          Select a node to inspect its edges. The table below is an equivalent accessible view; filters and hub hiding apply to both.
        </p>
      </section>

      <section>
        <div className="section-title">Selected entity — {inspected}</div>
        <div className="data-block">
          <div className="data-row">
            <span className="data-label">Observed window</span>
            <span>
              {formatObservedWindow(inspectedNode?.first_observed_at ?? null, inspectedNode?.last_observed_at ?? null)}
            </span>
          </div>
          <div className="data-row">
            <span className="data-label">Ownership context</span>
            <span>{describeOwnershipContext(inspectedNode?.ownership_context)}</span>
          </div>
          <div className="data-row">
            <span className="data-label">Evidence availability</span>
            <span>{describeEvidenceAvailability(inspectedNode?.evidence_available)}</span>
          </div>
          <div className="data-row">
            <span className="data-label">Edges in view</span>
            <span>
              {inspectedEdges.length
                ? inspectedEdges.map((edge) => {
                    const peer = edge.from === inspected ? edge.to : edge.from;
                    return `${peer} — ${formatRelationshipCategory(edge.category)} (${edge.temporal_state ?? 'CURRENT'})`;
                  }).join('; ')
                : 'No edges in this view'}
            </span>
          </div>
        </div>
      </section>

      <section>
        <div className="section-title">Related entities (list view)</div>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
          <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
            Related entities in the {temporalState.toLowerCase()} view — accessible alternative to the graph
          </caption>
          <thead>
            <tr>
              <th scope="col" style={{ textAlign: 'left' }}>Entity</th>
              <th scope="col" style={{ textAlign: 'left' }}>Category</th>
              <th scope="col" style={{ textAlign: 'left' }}>First observed</th>
              <th scope="col" style={{ textAlign: 'left' }}>Last observed</th>
              <th scope="col" style={{ textAlign: 'left' }}>Ownership context</th>
              <th scope="col" style={{ textAlign: 'left' }}>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {listedNodes.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ padding: '8px 0' }}>
                  No related entities in this view. This is not a clean no-match result.
                </td>
              </tr>
            ) : (
              listedNodes.map((node) => (
                <tr key={node.entity} style={{ borderTop: '1px solid var(--border)' }}>
                  <td style={{ padding: '6px 0', wordBreak: 'break-all' }}>{node.entity}</td>
                  <td style={{ padding: '6px 0' }}>{formatRelationshipCategory(node.category)}</td>
                  <td style={{ padding: '6px 0' }}>{node.first_observed_at?.slice(0, 10) ?? 'NOT COLLECTED'}</td>
                  <td style={{ padding: '6px 0' }}>{node.last_observed_at?.slice(0, 10) ?? 'NOT COLLECTED'}</td>
                  <td style={{ padding: '6px 0' }}>{describeOwnershipContext(node.ownership_context)}</td>
                  <td style={{ padding: '6px 0' }}>{describeEvidenceAvailability(node.evidence_available)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </section>

      <section>
        <div className="section-title">Relationship explanation</div>
        {([
          ['Explanation', workspace.explanation.explanation ?? RELATIONSHIP_NONE_RECORDED],
          ['Status', workspace.explanation.status ?? RELATIONSHIP_NONE_RECORDED],
          ['Reason', workspace.explanation.reason ?? RELATIONSHIP_NONE_RECORDED],
          ['Supporting observations', (workspace.explanation.supporting_observations ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
          ['Provenance', (workspace.explanation.provenance ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
          ['Shared-resource limitations', (workspace.explanation.shared_resource_limitations ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
          ['Correlation groups', (workspace.explanation.correlation_groups ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
          ['Contradictions', (workspace.explanation.contradictions ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
          ['Missing evidence', (workspace.explanation.missing_evidence ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
        ] as Array<[string, string]>).map(([label, value]) => (
          <div className="data-row" key={label}>
            <span className="data-label">{label}</span>
            <span>{value}</span>
          </div>
        ))}
      </section>

      <section>
        <div className="section-title">AI relationship explanation (operations readback)</div>
        <p className="quiet-note">
          Shown only when the authorized operations response supplies an explanation. An unavailable readback is never replaced with generated prose.
        </p>
        <RelationshipOperationsExplanation entity={finding.domain} />
      </section>

      <section>
        <div className="section-title">Permitted supporting evidence</div>
        {evidence.length ? (
          evidence.map((row) => (
            <div className="data-block" key={row.id}>
              <div className="data-row">
                <span className="data-label">{row.label}</span>
                <span>{row.value}</span>
              </div>
              {row.permitted ? (
                <>
                  <button
                    type="button"
                    className="btn-inline-action"
                    aria-expanded={expandedEvidence === row.id}
                    onClick={() =>
                      setExpandedEvidence((previous) => (previous === row.id ? null : row.id))
                    }
                  >
                    Open supporting evidence
                  </button>
                  {expandedEvidence === row.id && (
                    <p className="quiet-note" style={{ marginTop: 8 }}>{row.detail}</p>
                  )}
                </>
              ) : (
                <p className="quiet-note">{row.detail}</p>
              )}
            </div>
          ))
        ) : (
          <p className="quiet-note">{RELATIONSHIP_NONE_RECORDED} — no evidence references supplied.</p>
        )}
      </section>

      <section>
        <div className="section-title">Investigation cluster</div>
        <div className="data-block">
          {([
            ['Cluster id', workspace.cluster.cluster_id],
            ['Category', workspace.cluster.category],
            ['Membership', (workspace.cluster.membership ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
            ['Version history', (workspace.cluster.version_history ?? []).join(' · ') || RELATIONSHIP_NONE_RECORDED],
            ['Relationship strength', workspace.cluster.relationship_strength],
            ['Uncertainty', workspace.cluster.uncertainty],
            ['Status', workspace.cluster.status],
          ] as Array<[string, string | null | undefined]>).map(([label, value]) => (
            <div className="data-row" key={label}>
              <span className="data-label">{label}</span>
              <span>{value || RELATIONSHIP_NONE_RECORDED}</span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

export function DossierPane({
  activeFinding,
  currentData,
  currentScanId,
  scanning,
  scanError,
  dossierTab,
  onChangeTab,
  onOpenTakedown,
}: DossierPaneProps) {
  const { activeOrganization: reportOrganization } = useOrganizations();
  const [copiedDomain, setCopiedDomain] = useState(false);
  const [aiContextSource, setAiContextSource] = useState<AiContextSource>('investigation');
  const [reportDraftRequestNonce, setReportDraftRequestNonce] = useState(0);
  const [durableHistory, setDurableHistory] = useState<Array<Record<string, any>> | null>(null);

  useEffect(() => {
    if (dossierTab !== 'tab-history' || !reportOrganization || !currentData?.brand) return;
    let active = true;
    setDurableHistory(null);
    void apiFetch(
      `/api/durable/observations?entity=${encodeURIComponent(currentData.brand)}&entity_type=domain&limit=20&offset=0`,
      { headers: { 'X-Organization-Id': reportOrganization.id }, credentials: 'include' }
    )
      .then((response) => (response.ok ? response.json() : null))
      .then((payload) => {
        if (active) setDurableHistory(Array.isArray(payload?.items) ? payload.items : []);
      })
      .catch(() => {
        if (active) setDurableHistory([]);
      });
    return () => {
      active = false;
    };
  }, [dossierTab, reportOrganization, currentData?.brand]);
  const askAi = useCallback(
    (source: AiContextSource) => {
      setAiContextSource(source);
      onChangeTab('tab-ai');
    },
    [onChangeTab]
  );
  const contentRef = useRef<HTMLDivElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const rafRef = useRef<number>(0);
  const pointerStateRef = useRef<{ nx: number; ny: number }>({ nx: 0, ny: 0 });

  const syncStageVars = useCallback(() => {
    rafRef.current = 0;
    const scroller = contentRef.current;
    const stage = stageRef.current;
    if (!scroller || !stage) return;

    const maxScroll = Math.max(1, scroller.scrollHeight - scroller.clientHeight);
    const progress = Math.min(1, Math.max(0, scroller.scrollTop / maxScroll));
    const { nx, ny } = pointerStateRef.current;

    const strokeOffset = Math.round(-(2400 * progress) + nx * 260 + ny * 180);
    const tabletOffset = `${Math.round(-(0.55 * scroller.clientHeight * progress) + ny * 26)}px`;
    const rotateY = `${(20 + nx * 5).toFixed(2)}deg`;
    const rotateX = `${(-ny * 3.5).toFixed(2)}deg`;

    stage.style.setProperty('--strokeDashoffset', String(strokeOffset));
    stage.style.setProperty('--tabletVerticaloffset', tabletOffset);
    stage.style.setProperty('--tabletRotateY', rotateY);
    stage.style.setProperty('--tabletRotateX', rotateX);
  }, []);

  const scheduleStageSync = useCallback(() => {
    if (dossierTab !== 'tab-overview') return;
    if (!rafRef.current) {
      rafRef.current = window.requestAnimationFrame(syncStageVars);
    }
  }, [dossierTab, syncStageVars]);

  const stageRectRef = useRef<DOMRect | null>(null);

  const handleStagePointerEnter = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    stageRectRef.current = e.currentTarget.getBoundingClientRect();
  }, []);

  const handleStagePointerMove = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      const rect = stageRectRef.current ?? e.currentTarget.getBoundingClientRect();
      stageRectRef.current = rect;
      if (!rect.width || !rect.height) return;
      const nx = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      const ny = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
      pointerStateRef.current = { nx, ny };
      scheduleStageSync();
    },
    [scheduleStageSync]
  );

  const handleStagePointerLeave = useCallback(() => {
    stageRectRef.current = null;
    pointerStateRef.current = { nx: 0, ny: 0 };
    scheduleStageSync();
  }, [scheduleStageSync]);

  useEffect(() => {
    if (contentRef.current) {
      contentRef.current.scrollTop = 0;
    }
    pointerStateRef.current = { nx: 0, ny: 0 };
    if (stageRef.current) {
      stageRef.current.style.setProperty('--strokeDashoffset', '0');
      stageRef.current.style.setProperty('--tabletVerticaloffset', '0px');
      stageRef.current.style.setProperty('--tabletRotateY', '20deg');
      stageRef.current.style.setProperty('--tabletRotateX', '0deg');
    }
    return () => {
      if (rafRef.current) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = 0;
      }
    };
  }, [activeFinding?.domain, dossierTab]);

  if (scanError) {
    return (
      <div className="dossier-pane" id="investigation-drawer">
        <div className="empty-state" style={{ color: 'var(--crit)' }}>
          <strong>Scan failed:</strong> {scanError}
        </div>
      </div>
    );
  }

  if (!activeFinding) {
    return (
      <div className="dossier-pane" id="investigation-drawer">
        <div className="empty-state">
          {scanning
            ? 'Checking domains and IP addresses…'
            : currentData
              ? 'No domains returned for this scan.'
              : 'Select a domain from the list to inspect.'}
        </div>
      </div>
    );
  }

  const liveNow = isLiveFinding(activeFinding);
  const assessmentPrimaryTier = primaryTier(activeFinding);
  const isLiveThreat =
    activeFinding.score > 15 &&
    assessmentPrimaryTier !== 'UNDETERMINED' &&
    (activeFinding.status === 'LIVE INFRA' ||
      activeFinding.status === 'DRIFT DETECTED');

  const primaryIp = getPrimaryIp(activeFinding);
  const statusLabel = findingStatusLabel(activeFinding);
  const riskLevelLabel = formatPrimaryTier(activeFinding);

  const handleCopyDomain = async () => {
    try {
      await navigator.clipboard.writeText(activeFinding.domain);
      setCopiedDomain(true);
      window.setTimeout(() => setCopiedDomain(false), 1600);
    } catch {
      // Clipboard API may be restricted
    }
  };

  const tierTone =
    assessmentPrimaryTier === 'LOW' || assessmentPrimaryTier === 'UNDETERMINED'
      ? 'var(--low)'
      : assessmentPrimaryTier === 'CRITICAL'
        ? 'var(--crit)'
        : assessmentPrimaryTier === 'HIGH'
          ? 'var(--high)'
          : 'var(--watch)';

  const facts = activeFinding.facts;
  const hasMail = Boolean((facts?.mx_records?.length ?? 0) > 0);
  const hasMailProtection = Boolean(facts?.spf || facts?.dmarc);
  const hostingLabel = facts?.asn_org
    ? `${facts.asn_org}${facts.country ? ` (${facts.country})` : ''}`
    : liveNow
      ? 'Active server'
      : 'Not active';
  const domainAgeLabel =
    facts?.created_days_ago != null
      ? `${facts.created_days_ago} days`
      : 'Unknown';
  const dnsFreshness = describeDnsFreshness(facts);
  const tlsFreshness = describeTlsFreshness(facts);
  const threatIntel = threatIntelEvidence(activeFinding);
  const impact = activeFinding.business_impact;
  const inspection = activeFinding.inspection;
  const screenshotEntries = Object.entries(inspection?.screenshots ?? {});

  return (
    <div className="dossier-pane" id="investigation-drawer">
      <header className="dossier-header">
        <div className="dossier-top-row">
          <div className="dossier-identity">
            <div className="dossier-domain-wrap">
              <h3 className="dossier-domain">
                <DomainWithConfusables domain={activeFinding.domain} />
              </h3>
              <button
                type="button"
                className="btn-copy-inline"
                onClick={() => void handleCopyDomain()}
                aria-label="Copy domain name"
                title="Copy domain name"
              >
                {copiedDomain ? (
                  <>
                    <Check size={12} aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy size={12} aria-hidden="true" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="dossier-score-col">
            <div className="dossier-score" style={{ color: tierTone }}>
              {formatPrimaryTierShort(activeFinding)}
            </div>
            <div className="dossier-legacy-score">
              Legacy heuristic {activeFinding.score}/100
            </div>
          </div>
        </div>

        <div className="dossier-context-row">
          <span className="dossier-context-note" title="Deterministic assessment derived from evidence; provisional policy weights, not statistical calibration">
            {activeFinding?.threat_assessment?.explanation?.summary ??
              'Evidence-grounded explanation'}
          </span>
          {(activeFinding?.evidence_observations ?? []).some((obs) =>
            /synthetic/i.test(obs.provenance ?? '') || /synthetic/i.test(obs.provider_id ?? '')
          ) && (
            <span className="dossier-synthetic-chip" title="Observations for this finding come from synthetic fixture sources, not live collection">
              Synthetic fixture evidence
            </span>
          )}
        </div>
      </header>

      {(() => {
        const evidenceActive = EVIDENCE_TABS.includes(dossierTab);
        const labelFor = (id: DossierTab) =>
          DOSSIER_TABS.find(([tabId]) => tabId === id)?.[1] ?? id;
        // Primary row: one "Evidence" entry replaces three tabs; the evidence
        // sub-tabs below keep every view reachable.
        const primary: Array<{ id: DossierTab; label: string; active: boolean; onClick: () => void }> = [
          { id: 'tab-overview', label: labelFor('tab-overview'), active: dossierTab === 'tab-overview', onClick: () => onChangeTab('tab-overview') },
          {
            id: 'tab-assessment',
            label: 'Evidence',
            active: evidenceActive,
            onClick: () => (evidenceActive ? undefined : onChangeTab('tab-assessment')),
          },
          { id: 'tab-ai', label: labelFor('tab-ai'), active: dossierTab === 'tab-ai', onClick: () => onChangeTab('tab-ai') },
          { id: 'tab-history', label: labelFor('tab-history'), active: dossierTab === 'tab-history', onClick: () => onChangeTab('tab-history') },
          { id: 'tab-relationships', label: labelFor('tab-relationships'), active: dossierTab === 'tab-relationships', onClick: () => onChangeTab('tab-relationships') },
          { id: 'tab-osint', label: labelFor('tab-osint'), active: dossierTab === 'tab-osint', onClick: () => onChangeTab('tab-osint') },
        ];
        return (
          <>
            <div className="dossier-tabs" role="tablist" aria-label="Domain details">
              {primary.map(({ id, label, active, onClick }) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  className={`dossier-tab ${active ? 'active' : ''}`}
                  onClick={onClick}
                >
                  {label}
                </button>
              ))}
            </div>
            {evidenceActive && (
              <div className="dossier-tabs dossier-subtabs" role="tablist" aria-label="Evidence views">
                {EVIDENCE_TABS.map((id) => (
                  <button
                    key={id}
                    type="button"
                    role="tab"
                    aria-selected={dossierTab === id}
                    className={`dossier-tab dossier-subtab ${dossierTab === id ? 'active' : ''}`}
                    onClick={() => onChangeTab(id)}
                  >
                    {labelFor(id)}
                  </button>
                ))}
              </div>
            )}
          </>
        );
      })()}

      <div
        ref={contentRef}
        className={`dossier-content ${dossierTab === 'tab-overview' ? 'is-story-mode' : ''}`}
        onScroll={scheduleStageSync}
        onPointerEnter={handleStagePointerEnter}
        onPointerMove={handleStagePointerMove}
        onPointerLeave={handleStagePointerLeave}
      >
        {dossierTab === 'tab-overview' && (
          <>
          <div
            ref={stageRef}
            className="cp-main"
            style={
              {
                '--strokeDashoffset': '0',
                '--tabletVerticaloffset': '0px',
                '--tabletRotateY': '20deg',
                '--tabletRotateX': '0deg',
              } as React.CSSProperties
            }
          >
            {/* 3D Tilted Tablet Background */}
            <div className="cp-world3d" aria-hidden="true">
              <div className="cp-tablet" />
            </div>

            {/* Interactive Moving SVG Ribbons */}
            <svg
              id="cp-svgPaths"
              width="740"
              height="2000"
              viewBox="0 0 740 2000"
              xmlns="http://www.w3.org/2000/svg"
              aria-hidden="true"
            >
              <defs>
                <linearGradient id="cp-cl1" gradientUnits="objectBoundingBox" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="15%" stopColor="#0c4a6e" />
                  <stop offset="48%" stopColor="#0284c7" />
                  <stop offset="78%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#e0f2fe" />
                </linearGradient>
                <path
                  id="cp-linePath01"
                  d="m 106,45h 375c 114,0 226,128 226,235v 236c 0,136 -122,222 -224,221l -182,-2c -89,1 -141,42 -142,158l -2,204c -1,117 37,173 134,173h 186c 110,-3 230,111 230,220v 242c 0,113 -125,225 -248,225H 105"
                />
                <path
                  id="cp-linePath02"
                  d="m 33,85h 444c 96,0 190,107 190,201v 224c 0,116 -98,188 -190,187l -192,-2c -92,0 -166,75 -166,168v 278c 0,94 74,169 166,169h 194c 92,0 188,94 188,188v 228c 0,94 -104,191 -214,191H 105"
                />
                <path
                  id="cp-linePath03"
                  d="m 155,127h 308c 94,0 162,86 162,177v 178c 0,109 -50,174 -166,173L 277,653C 158,653 77,762 77,849v 302c 0,118 107,196 180,197l 204,4c 92,0 164,67 164,160v 200c 0,91 -89,163 -188,163H 105"
                />
                <path
                  id="cp-linePath04"
                  d="m 283,173c 2,0 165,0 165,0C 544,175 577,238 577,330v 156c 0,94 -48,126 -140,125L 269,609C 167,602 29,702 29,851v 312c 0,111 101,235 242,235h 162c 109,1 144,49 144,136v 162c 0,73 -53,130 -118,130l -353,1"
                />
              </defs>
              <use href="#cp-linePath01" className="cp-path-01" />
              <use href="#cp-linePath02" className="cp-path-02" />
              <use href="#cp-linePath03" className="cp-path-03" />
              <use href="#cp-linePath04" className="cp-path-04" />
            </svg>

            {/* 4 Theme-Matched Cards */}
            <div className="cp-cards">
              {/* Card 1: Domain & IP */}
              <div className="cp-card-wrapper">
                <article className="cp-card cp-card-hero">
                  <div className="cp-card-inner">
                    <div>
                      <div className="cp-card-eyebrow">Overview</div>
                      <h4 className="cp-card-heading">{activeFinding.domain}</h4>
                    </div>
                    <div className="cp-hero-facts">
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">IP Address</span>
                        <span className="cp-fact-v">{primaryIp}</span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Status</span>
                        <span className="cp-fact-v">{statusLabel}</span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Verification</span>
                        <span className="cp-fact-v">
                          {describeVerification(activeFinding)}
                        </span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Evidence</span>
                        <span className="cp-fact-v">
                          {activeFinding.evidence_observations?.length ?? 0} normalized observation(s)
                          {(activeFinding.evidence_correlation?.independence_counts?.SHARED_UPSTREAM ?? 0) > 0
                            ? ` · ${activeFinding.evidence_correlation?.independence_counts?.SHARED_UPSTREAM} shared-upstream`
                            : ''}
                        </span>
                      </div>
                      {(activeFinding.evidence_correlation?.contradictions?.length ?? 0) > 0 && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">Conflicting evidence</span>
                          <span className="cp-fact-v">
                            {activeFinding.evidence_correlation?.contradictions?.length} contradiction(s) retained
                          </span>
                        </div>
                      )}
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Pattern</span>
                        <span className="cp-fact-v">
                          {formatTechnique(activeFinding.candidate.technique)}
                        </span>
                      </div>
                      {activeFinding.facts?.registrar && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">Registrar</span>
                          <span className="cp-fact-v">{activeFinding.facts.registrar}</span>
                        </div>
                      )}
                      {(activeFinding.facts?.asn || activeFinding.facts?.asn_org) && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">Infrastructure</span>
                          <span className="cp-fact-v">
                            {[activeFinding.facts?.asn, activeFinding.facts?.asn_org, activeFinding.facts?.country]
                              .filter(Boolean)
                              .join(' · ')}
                          </span>
                        </div>
                      )}
                      {(activeFinding.facts?.a_records?.length ?? 0) > 0 && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">A records</span>
                          <span className="cp-fact-v">{activeFinding.facts?.a_records?.join(', ')}</span>
                        </div>
                      )}
                      {(activeFinding.facts?.mx_records?.length ?? 0) > 0 && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">Mail hosts</span>
                          <span className="cp-fact-v">{activeFinding.facts?.mx_records?.join(', ')}</span>
                        </div>
                      )}
                      {activeFinding.facts?.spf && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">SPF</span>
                          <span className="cp-fact-v">{activeFinding.facts.spf}</span>
                        </div>
                      )}
                      {activeFinding.facts?.dmarc && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">DMARC</span>
                          <span className="cp-fact-v">{activeFinding.facts.dmarc}</span>
                        </div>
                      )}
                      {activeFinding.facts?.tls_issuer && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">Certificate</span>
                          <span className="cp-fact-v">
                            {[activeFinding.facts?.tls_issuer, activeFinding.facts?.tls_not_after]
                              .filter(Boolean)
                              .join(' · ')}
                          </span>
                        </div>
                      )}
                      {activeFinding.facts?.observed_at && (
                        <div className="cp-fact-row">
                          <span className="cp-fact-k">Observed</span>
                          <span className="cp-fact-v">{activeFinding.facts.observed_at}</span>
                        </div>
                      )}
                      <details className="dossier-legacy-details">
                        <summary>Legacy scoring detail</summary>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Legacy Heuristic Score</span>
                        <span className="cp-fact-v" style={{ color: tierTone }}>
                          {activeFinding.score} / 100 · {riskLevelLabel}
                        </span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Primary Classification</span>
                        <span className="cp-fact-v">
                          {formatPrimaryTier(activeFinding)}
                          {isLegacyAssessment(activeFinding)
                            ? ' · legacy heuristic value (compatibility)'
                            : ' · evidence-aware'}
                        </span>
                      </div>
                      </details>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Threat Assessment</span>
                        <span className="cp-fact-v">
                          {activeFinding.threat_assessment?.threat_risk_tier ?? 'UNDETERMINED'}
                          {activeFinding.threat_assessment
                            ? ` · confidence ${activeFinding.threat_assessment.evidence_confidence_level}`
                            : ''}
                        </span>
                      </div>
                    </div>
                  </div>
                </article>
              </div>

              {/* Card 2: Key Findings */}
              <div className="cp-card-wrapper">
                <article className="cp-card">
                  <div className="cp-card-inner">
                    <div>
                      <div className="cp-card-eyebrow">Signals</div>
                      <h4 className="cp-card-heading">Key Findings</h4>
                    </div>
                    <div className="cp-card-body">
                      {activeFinding.signals.length > 0 ? (
                        <ul className="cp-plain-list">
                          {activeFinding.signals.slice(0, 4).map((s, idx) => (
                            <li key={idx} className="cp-plain-item">
                              <span className="cp-plain-title">{s.label}</span>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <div className="cp-hero-facts">
                          <div className="cp-fact-row">
                            <span className="cp-fact-k">Alerts</span>
                            <span className="cp-fact-v">None</span>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </article>
              </div>

              {/* Card 3: Server & Configuration */}
              <div className="cp-card-wrapper">
                <article className="cp-card">
                  <div className="cp-card-inner">
                    <div>
                      <div className="cp-card-eyebrow">Infrastructure</div>
                      <h4 className="cp-card-heading">Server &amp; Configuration</h4>
                    </div>
                    <div className="cp-hero-facts">
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">IP Address</span>
                        <span className="cp-fact-v">{primaryIp}</span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Hosting</span>
                        <span className="cp-fact-v">{hostingLabel}</span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Email Sending</span>
                        <span className="cp-fact-v">{hasMail ? 'Active' : 'None'}</span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Email Protection</span>
                        <span className="cp-fact-v">
                          {liveNow
                            ? hasMailProtection
                              ? 'Protected'
                              : 'Missing'
                            : 'Not active'}
                        </span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Domain Age</span>
                        <span className="cp-fact-v">{domainAgeLabel}</span>
                      </div>
                    </div>
                  </div>
                </article>
              </div>

              {/* Card 4: Next Step */}
              <div className="cp-card-wrapper">
                <article className="cp-card">
                  <div className="cp-card-inner">
                    <div>
                      <div className="cp-card-eyebrow">Response</div>
                      <h4 className="cp-card-heading">Action Status</h4>
                    </div>
                    <div className="cp-hero-facts">
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Risk Level</span>
                        <span className="cp-fact-v" style={{ color: tierTone }}>
                          {riskLevelLabel}
                        </span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Live Server</span>
                        <span className="cp-fact-v">{liveNow ? 'Yes' : 'No'}</span>
                      </div>
                      <div className="cp-fact-row">
                        <span className="cp-fact-k">Takedown</span>
                        <span className="cp-fact-v">
                          {isLiveThreat ? 'Recommended' : 'Not required'}
                        </span>
                      </div>
                    </div>
                    <div className="cp-card-cta">
                      {isLiveThreat && currentScanId ? (
                        <button
                          type="button"
                          className="btn-inline-action"
                          onClick={() => onChangeTab('tab-osint')}
                        >
                          <span>Open response actions</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn-inline-action"
                          onClick={() => onChangeTab('tab-infra')}
                        >
                          <span>View Server &amp; DNS</span>
                        </button>
                      )}
                    </div>
                  </div>
                </article>
              </div>
            </div>
          </div>

          <section className="dossier-stack" style={{ marginTop: 24 }}>
            <RiskTrendChart
              activeFinding={activeFinding}
              currentData={currentData}
              currentScanId={currentScanId}
            />

            <section>
              <div className="section-title">Confidence &amp; Evidence Support</div>
              {activeFinding.confidence_score != null ? (
                <>
                  <div className="data-row">
                    <span className="data-label">Confidence</span>
                    <span>
                      {activeFinding.confidence_score}/100 (
                      {activeFinding.confidence_level || 'UNKNOWN'})
                    </span>
                  </div>
                  <p className="quiet-note">
                    Evidence corroboration, not the likelihood that this domain is malicious.
                  </p>
                  {(activeFinding.confidence_factors ?? []).length > 0 && (
                    <p className="quiet-note">
                      Factors: {activeFinding.confidence_factors.join(' · ')}
                    </p>
                  )}
                  {(activeFinding.confidence_missing ?? []).length > 0 && (
                    <p className="quiet-note">
                      Missing / limitations: {activeFinding.confidence_missing.join(' · ')}
                    </p>
                  )}
                </>
              ) : (
                <p className="quiet-note">
                  Confidence not available from the backend for this finding.
                </p>
              )}
              {activeFinding.initial_score != null &&
                (activeFinding.initial_score !== activeFinding.score ||
                  (activeFinding.initial_tier != null &&
                    activeFinding.initial_tier !== activeFinding.tier)) && (
                  <p className="quiet-note">
                    Initial assessment: {activeFinding.initial_score}/100
                    {activeFinding.initial_tier ? ` (${activeFinding.initial_tier})` : ''} →
                    final {activeFinding.score}/100 ({activeFinding.tier})
                  </p>
                )}
              {activeFinding.score_capped ? (
                <p className="quiet-note">
                  Signal contributions total {activeFinding.signal_total ?? 'unknown'};
                  score is capped at 100.
                </p>
              ) : null}
              <div className="dossier-action-group" style={{ marginTop: 8 }}>
                <AiEntryButton
                  label="Ask AI about these investigation details"
                  onAsk={() => askAi('investigation')}
                />
              </div>
            </section>

            <section>
              <div className="section-title">
                Business Impact (this finding — potential, modeled)
              </div>
              {impact ? (
                <>
                  <div className="data-grid">
                    <div className="data-block">
                      <div className="data-row">
                        <span className="data-label">Impact Level</span>
                        <span>{impact.impact_level || 'Not calculated'}</span>
                      </div>
                      <div className="data-row">
                        <span className="data-label">Financial Exposure</span>
                        <span>{impact.financial_exposure_level || 'Not calculated'}</span>
                      </div>
                      <div className="data-row">
                        <span className="data-label">Reputation Damage</span>
                        <span>{impact.reputation_damage_potential || 'Not calculated'}</span>
                      </div>
                    </div>
                    <div className="data-block">
                      <div className="data-row">
                        <span className="data-label">Harm Categories</span>
                        <span>{(impact.harm_categories ?? []).join(', ') || 'None listed'}</span>
                      </div>
                      <div className="data-row">
                        <span className="data-label">Stakeholders</span>
                        <span>{(impact.affected_stakeholders ?? []).join(', ') || 'None listed'}</span>
                      </div>
                    </div>
                  </div>
                  <div className="data-block" style={{ marginTop: 8 }}>
                    <div className="data-row">
                      <span className="data-label">Summary</span>
                      <span>{impact.summary || 'Not calculated'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Recommended</span>
                      <span>{(impact.recommended_remediation ?? []).join('; ') || 'None listed'}</span>
                    </div>
                  </div>
                  <p className="quiet-note">
                    Potential consequences modeled from this finding's indicators;
                    not a verified financial loss and not the scan-level aggregate.
                  </p>
                </>
              ) : (
                <p className="quiet-note">
                  Impact assessment not calculated for this finding.
                </p>
              )}
            </section>
          </section>
          </>
        )}

        {dossierTab === 'tab-assessment' && (
          <div className="dossier-stack">
            <section>
              <div className="section-title">Unified Assessment — {DIE10_SHADOW_LABEL}</div>
              <p className="quiet-note">{DIE10_ASSESSMENT_SCOPE_NOTE}</p>
            </section>
            <details className="dossier-legacy-details">
              <summary>Experimental assessment detail</summary>
            {buildUnifiedAssessment(activeFinding).map((category) => (
              <section key={category.key}>
                <div className="section-title">{category.label}</div>
                <div className="data-block">
                  {category.rows.map((row) => (
                    <div className="data-row" key={`${category.key}-${row.label}`}>
                      <span className="data-label">{row.label}</span>
                      <span>{row.value}</span>
                    </div>
                  ))}
                </div>
              </section>
            ))}
            </details>
          </div>
        )}

        {/* UIX-05: keep the AI panel mounted (hidden) across tab switches so a
            generated assessment survives leaving and reopening the tab
            within the session; the module-level cache in DomainAiPanel keys
            results by domain+organization. */}
        <div hidden={dossierTab !== 'tab-ai'}>
          <div className="dossier-stack">
            <DomainAiPanel
              finding={activeFinding}
              scanId={currentScanId}
              contextSource={aiContextSource}
              reportDraftRequestNonce={reportDraftRequestNonce}
            />
          </div>
        </div>

        {dossierTab === 'tab-infra' && (
          <div className="dossier-stack">
            <section>
              <div className="section-title">DNS Status &amp; Freshness</div>
              <div className="data-grid">
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Source</span>
                    <span>{facts?.source || 'No data'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">DNS Status</span>
                    <span>{facts?.dns_status || 'Not collected'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">DNS Freshness</span>
                    <span>{dnsFreshness}</span>
                  </div>
                </div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">TLS Freshness</span>
                    <span>{tlsFreshness}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">TLS Observed At</span>
                    <span>{facts?.tls_observed_at || 'Not recorded'}</span>
                  </div>
                </div>
              </div>
              <p className="quiet-note">
                DNS/TLS observation times are separate from certificate validity dates.
                Unknown or unavailable freshness is not displayed as a current observation.
              </p>
            </section>

            <section>
              <div className="section-title">IP &amp; Mail Setup</div>
              <div className="data-grid">
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">IPv4 Address</span>
                    <span>{facts?.a_records?.join(', ') || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">IPv6 Address</span>
                    <span>{facts?.aaaa_records?.join(', ') || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Mail Servers</span>
                    <span>{facts?.mx_records?.join(', ') || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Name Servers</span>
                    <span>{facts?.ns_records?.join(', ') || 'None'}</span>
                  </div>
                </div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">SPF Protection</span>
                    <span>{facts?.spf ? 'Present' : 'Missing / not observed'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">DMARC Protection</span>
                    <span>{facts?.dmarc ? 'Present' : 'Missing / not observed'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Registrar</span>
                    <span>{facts?.registrar || 'Unknown'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Domain Age</span>
                    <span>{facts?.created_days_ago != null ? `${facts.created_days_ago} days` : 'Unknown'}</span>
                  </div>
                </div>
              </div>
            </section>

            <section>
              <div className="section-title">SSL Certificate</div>
              <div className="data-grid">
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Issuer</span>
                    <span>{facts?.tls_issuer || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Issued To</span>
                    <span>{facts?.tls_subject || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Fingerprint</span>
                    <span style={{ wordBreak: 'break-all' }}>{facts?.tls_fingerprint || 'None'}</span>
                  </div>
                </div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Valid From</span>
                    <span>
                      {facts?.tls_not_before && facts.tls_not_before !== 'N/A'
                        ? facts.tls_not_before.slice(0, 10)
                        : 'N/A'}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Valid Until</span>
                    <span>
                      {facts?.tls_not_after && facts.tls_not_after !== 'N/A'
                        ? facts.tls_not_after.slice(0, 10)
                        : 'N/A'}
                    </span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">SANs</span>
                    <span>{facts?.tls_sans?.join(', ') || 'None'}</span>
                  </div>
                </div>
              </div>
            </section>

            <section>
              <div className="section-title">Hosting Provider</div>
              <div className="data-grid">
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Provider</span>
                    <span>{facts?.asn_org || 'Unknown'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">ASN</span>
                    <span>{facts?.asn || 'Unknown'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Country</span>
                    <span>{facts?.country || 'Unknown'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Netblock</span>
                    <span>{facts?.netblock || 'Unknown'}</span>
                  </div>
                </div>
                <div className="data-block">
                  <div className="data-row">
                    <span className="data-label">Server Role</span>
                    <span>{facts?.infra_role || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">rDNS / PTR</span>
                    <span>{facts?.rdns || 'None'}</span>
                  </div>
                  <div className="data-row">
                    <span className="data-label">Abuse Contact</span>
                    <span>{facts?.abuse_contact || 'Unavailable'}</span>
                  </div>
                </div>
              </div>
              {facts && facts.past_ips.length > 0 ? (
                <div className="data-block" style={{ marginTop: 8 }}>
                  {facts.past_ips.map((past, idx) => (
                    <div className="data-row" key={`${past.ip}-${idx}`}>
                      <span className="data-label">Historical IP</span>
                      <span>
                        {past.ip}
                        {past.seen ? ` · ${past.seen.slice(0, 10)}` : ''}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="quiet-note">No historical IP observations recorded.</p>
              )}
            </section>

            <section>
              <div className="section-title">Normalized Intelligence Evidence &amp; Provenance</div>
              <p className="quiet-note">{INTELLIGENCE_SCOPE_NOTE}</p>
              {attributionNotice(activeFinding) && (
                <p className="quiet-note" style={{ marginTop: 6 }}>
                  Attribution: {attributionNotice(activeFinding)}
                </p>
              )}
              {buildIntelligenceCategories(activeFinding).map((category) => (
                <div className="data-block" key={category.key} style={{ marginTop: 10 }}>
                  <div className="data-row">
                    <span className="data-label" style={{ fontWeight: 600 }}>
                      {category.label}
                    </span>
                    <span className="quiet-note">{category.rows.length} field(s)</span>
                  </div>
                  {category.rows.map((row, idx) => (
                    <div className="data-row" key={`${category.key}-${row.label}-${idx}`}>
                      <span className="data-label">{row.label}</span>
                      <span style={{ overflowWrap: 'anywhere' }}>{row.value}</span>
                    </div>
                  ))}
                </div>
              ))}
            </section>

            <section>
              <div className="section-title">Website Inspection</div>
              {inspection ? (
                <>
                  <div className="data-block">
                    <div className="data-row">
                      <span className="data-label">Title</span>
                      <span>{inspection.title || 'Not available'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Final URL</span>
                      <span style={{ overflowWrap: 'anywhere' }}>{inspection.final_url}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Forms observed</span>
                      <span>{inspection.forms.length}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Redirects observed</span>
                      <span>{inspection.redirects.length}</span>
                    </div>
                  </div>
                  {inspection.errors.length > 0 && (
                    <p className="quiet-note" style={{ color: 'var(--crit)' }}>
                      Inspection errors: {inspection.errors.join(' · ')}
                    </p>
                  )}
                  {screenshotEntries.length > 0 ? (
                    <div className="data-block" style={{ marginTop: 8 }}>
                      {screenshotEntries.map(([kind, ref]) => (
                        <div className="data-row" key={kind}>
                          <span className="data-label">{kind}</span>
                          <span>
                            {currentScanId ? (
                              <a
                                className="intel-link"
                                href={resolveApiUrl(
                                  `/api/screenshot/${currentScanId}/${encodeURIComponent(ref.path)}`
                                )}
                                target="_blank"
                                rel="noopener noreferrer"
                              >
                                Open screenshot reference
                              </a>
                            ) : (
                              'Screenshot reference unavailable (no scan id)'
                            )}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="quiet-note">No screenshot references supplied.</p>
                  )}
                </>
              ) : (
                <p className="quiet-note">Website inspection was not performed for this finding.</p>
              )}
            </section>
          </div>
        )}

        {dossierTab === 'tab-dna' && (
          <div className="dossier-stack">
            {activeFinding.dna ? (
              <>
                <section>
                  <div className="section-title">Brand Similarity</div>
                  <div className="data-grid">
                    <div className="data-block">
                      <div className="data-row">
                        <span className="data-label">Domain-name lexical similarity</span>
                        <strong>{activeFinding.dna.similarity_pct}%</strong>
                      </div>
                      <div className="data-row">
                        <span className="data-label">Uses Brand Logo</span>
                        <span>{describeDnaMatch(activeFinding.dna, 'logo_match')}</span>
                      </div>
                    </div>
                    <div className="data-block">
                      <div className="data-row">
                        <span className="data-label">Login Form Found</span>
                        <span>{describeDnaMatch(activeFinding.dna, 'login_form')}</span>
                      </div>
                      <div className="data-row">
                        <span className="data-label">Visual Clone</span>
                        <span>{describeDnaMatch(activeFinding.dna, 'visual_match')}</span>
                      </div>
                    </div>
                  </div>
                  <div className="dna-phrases-row">
                    Matched text: {activeFinding.dna.matched_phrases.join(', ')}
                  </div>
                </section>

                <section>
                  <div className="section-title">Recent Changes</div>
                  {activeFinding.drift && activeFinding.drift_data ? (
                    <div className="drift-box">
                      <div className="drift-step-label">Earlier Scan</div>
                      <div className="drift-step-val">{activeFinding.drift_data.before}</div>
                      <div className="drift-step-label" style={{ marginTop: 14 }}>
                        Latest Scan
                      </div>
                      <div className="drift-step-val" style={{ color: 'var(--crit)' }}>
                        {activeFinding.drift_data.after}
                      </div>
                    </div>
                  ) : (
                    <p className="quiet-note">No changes detected.</p>
                  )}
                </section>
              </>
            ) : (
              <p className="quiet-note">No clone indicators found.</p>
            )}

            <section>
              <div className="section-title">Observed Timeline</div>
              {activeFinding.timeline.length > 0 ? (
                activeFinding.timeline.map((event, idx) => (
                  <div className="data-row" key={`${event.time}-${idx}`}>
                    <span className="data-label">
                      {event.time.slice(0, 16).replace('T', ' ')}
                    </span>
                    <span>
                      {event.kind}: {event.event}
                      {event.source ? ` · ${event.source}` : ''}
                      {event.synthetic ? ' · SYNTHETIC' : ''}
                    </span>
                  </div>
                ))
              ) : (
                <p className="quiet-note">
                  No genuine timestamped historical observations recorded.
                </p>
              )}
            </section>
          </div>
        )}

        {dossierTab === 'tab-history' && (
          <div className="dossier-stack">
            <p className="quiet-note">{HISTORICAL_INTELLIGENCE_SCOPE_NOTE}</p>
            <section>
              <div className="section-title">Stored durable observations — {currentData?.brand ?? 'brand'}</div>
              {durableHistory === null ? (
                <p className="quiet-note">Loading stored observations…</p>
              ) : durableHistory.length === 0 ? (
                <p className="quiet-note">No durable observations are stored for this brand.</p>
              ) : (
                <div className="data-block">
                  {durableHistory.slice(0, 20).map((item, index) => {
                    const provBadge = formatEvidenceProvenanceBadge({
                      provenance: item.provenance,
                      data_provenance: item.data_provenance,
                      freshness: item.freshness,
                      observation_freshness: item.observation_freshness,
                      status: item.status,
                    });
                    const sourceLabel = String(
                      item.upstream_source ?? item.provider_id ?? item.source ?? 'stored'
                    );
                    const timeLabel = item.observed_at
                      ? `observed ${String(item.observed_at)}`
                      : `observation time unknown${item.collected_at ? ` · collected ${String(item.collected_at)}` : ''}`;
                    return (
                      <div className="data-row" key={String(item.observation_id ?? index)}>
                        <span className="data-label">
                          {String(item.evidence_type ?? 'observation')} · {sourceLabel}
                        </span>
                        <span style={{ overflowWrap: 'anywhere' }}>
                          {item.value ? `${String(item.value)} · ` : ''}
                          {provBadge} · {timeLabel}
                          {item.registration_created_at
                            ? ` · registered ${String(item.registration_created_at)}`
                            : ''}
                          {item.license_ref ? ` · licence: ${String(item.license_ref)}` : ''}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
            <div className="dossier-action-group">
              <AiEntryButton
                label="Ask AI about this historical timeline"
                onAsk={() => askAi('history')}
              />
            </div>
            <section>
              <div className="section-title">Visual history</div>
              {currentScanId && activeFinding?.inspection?.screenshots
                && Object.values(activeFinding.inspection.screenshots)[0] ? (
                <img
                  className="history-screenshot"
                  alt="Captured investigation screenshot"
                  src={resolveApiUrl(
                    `/api/screenshot/${encodeURIComponent(currentScanId)}/${encodeURIComponent(
                      Object.values(activeFinding.inspection.screenshots)[0].path
                    )}`
                  )}
                />
              ) : (
                <p className="quiet-note">Screenshot unavailable; no result collected.</p>
              )}
            </section>
            {buildHistoricalIntelligence(activeFinding).map((category) => (
              <section key={category.key}>
                <div className="section-title">{category.label}</div>
                <div className="data-block">
                  {category.rows.map((row) => (
                    <div className="data-row" key={`${category.key}-${row.label}`}>
                      <span className="data-label">{row.label}</span>
                      <span>{row.value}</span>
                    </div>
                  ))}
                </div>
              </section>
            ))}
          </div>
        )}

        {dossierTab === 'tab-relationships' && (
          <RelationshipsPanel
            finding={activeFinding}
            findings={currentData?.findings ?? []}
            clusters={currentData?.clusters ?? []}
            onAskAi={askAi}
          />
        )}

        {dossierTab === 'tab-osint' && (
          <div className="dossier-stack">
            <section>
              <div className="section-title">Response &amp; Takedown</div>
              {isLiveThreat ? (
                <div className="response-action-bar">
                  <button
                    type="button"
                    className="wb-btn"
                    onClick={() => onOpenTakedown(activeFinding.domain)}
                  >
                    Create Takedown Notice
                  </button>
                  <a
                    className="btn-outline"
                    style={{ textDecoration: 'none', padding: '9px 14px' }}
                    href={
                      currentScanId
                        ? resolveApiUrl(
                            `/api/export/misp/${encodeURIComponent(
                              activeFinding.domain
                            )}?scan_id=${currentScanId}`
                          )
                        : '#'
                    }
                    download
                  >
                    Download MISP JSON
                  </a>
                  <button
                    type="button"
                    className="btn-inline-action"
                    onClick={() => {
                      setReportDraftRequestNonce((nonce) => nonce + 1);
                      onChangeTab('tab-ai');
                    }}
                  >
                    Takedown Report (local draft)
                  </button>
                </div>
              ) : (
                <div className="quiet-empty-box">
                  Not eligible for takedown: no live infrastructure is currently observed.
                </div>
              )}
            </section>

            {reportOrganization && currentScanId && (
              <section>
                <div className="section-title">Evidence &amp; report exports</div>
                <ReportDownloads
                  key={`${reportOrganization.id}:${currentScanId}`}
                  organizationId={reportOrganization.id}
                  kind="investigation"
                  sourceId={currentScanId}
                />
              </section>
            )}

            <section>
              <div className="section-title">Threat Intelligence Evidence</div>
              <p className="quiet-note">
                {threatIntel.kind === 'no_match'
                  ? 'Explicit no-match: '
                  : threatIntel.kind === 'unavailable'
                    ? 'Unavailable (not a clean result): '
                    : threatIntel.kind === 'stale'
                      ? 'Stale evidence (not current): '
                      : threatIntel.kind === 'match'
                        ? 'Positive match: '
                        : 'No supplied evidence: '}
                {threatIntel.text}
              </p>
              {(activeFinding.confidence_factors ?? []).length > 0 && (
                <p className="quiet-note">
                  Confidence factors: {activeFinding.confidence_factors.join(' · ')}
                </p>
              )}
              {(activeFinding.confidence_missing ?? []).length > 0 && (
                <p className="quiet-note">
                  Missing / limitations: {activeFinding.confidence_missing.join(' · ')}
                </p>
              )}
            </section>

            <section>
              <div className="section-title">Monitoring alerts</div>
              <p className="quiet-note">
                Alert records are supplied by the authorized monitoring view. This entry point carries no alert data and makes no determination.
              </p>
              <div className="dossier-action-group" style={{ marginTop: 8 }}>
                <AiEntryButton
                  label="Ask AI about monitoring alerts"
                  onAsk={() => askAi('monitoring')}
                />
              </div>
            </section>

            <section>
              <div className="section-title">Reports &amp; Feeds</div>
              <div className="dossier-action-group" style={{ marginBottom: 8 }}>
                <AiEntryButton
                  label="Ask AI about these reports"
                  onAsk={() => askAi('report')}
                />
              </div>
              {(activeFinding.osint.intel ?? []).length > 0 ? (
                activeFinding.osint.intel!.map((n, i) => {
                  const href = safeExternalUrl(n.link);
                  return (
                    <div key={i} className="news-card">
                      <div className="news-header">
                        <div>
                          <div className="news-source">{n.source}</div>
                          <div className="news-type">
                            {n.type} · {n.sentiment}
                          </div>
                        </div>
                      </div>
                      <div className="news-title">{n.title}</div>
                      <div className="news-meta">
                        <span>{n.date.slice(0, 10)}</span>
                        {href && (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="intel-link"
                          >
                            View Source ↗
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })
              ) : (
                <p className="quiet-note">No reports supplied.</p>
              )}
            </section>

            <section>
              <div className="section-title">Quick Lookup Links</div>
              <div className="osint-grid">
                {Object.entries(activeFinding.osint.links ?? {}).map(
                  ([category, links]) => (
                    <div key={category} className="osint-category">
                      <div className="osint-cat-title">{formatTechnique(category)}</div>
                      {links.map((l, idx) => {
                        const href = safeExternalUrl(l.url);
                        return (
                          <div key={idx} className="osint-link-item">
                            <div className="osint-link-top">
                              <span className="osint-source">{l.source}</span>
                              {href && (
                                <a
                                  href={href}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="intel-link"
                                >
                                  Open ↗
                                </a>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )
                )}
              </div>
            </section>
          </div>
        )}
      </div>
    </div>
  );
}

