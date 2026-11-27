/**
 * Report tab: shows a generated analysis report exactly as the backend returns it.
 *
 * Takes the report object (prop: report). When it is missing, an empty-state card explains that
 * no report is available. Otherwise it renders, in order: the narrative, a coverage statement and
 * reference details, an evidence graph (GraphView), recommendations with their priority, the
 * claims made in the narrative, and uncertainty notes. A footer shows the recommendation policy
 * version, the generation time and the report id.
 *
 * Rules: the report is evidence-based and written by the backend. The UI only displays it, adds
 * no claims of its own, and shows uncertainty notes and coverage limits openly. Report text is
 * rendered as plain text, never as HTML.
 *
 * Known limit: the reporting engine (Phase 4) is not built yet, so for now analyses return no
 * report and the parent pages show "No report".
 */
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileText,
  Fingerprint,
  GitBranch,
  ListChecks,
  MessageSquareQuote,
  Network,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { Badge, Card, CardHeader, CopyButton, EmptyState } from '../../components/ui.jsx';
import GraphView from '../../components/GraphView.jsx';
import {
  downloadJson,
  formatDateTime,
  titleCase,
  TONE,
  truncate,
} from '../../lib/format.js';

const PRIORITY_TONE = {
  high: 'danger',
  review: 'warn',
  low: 'info',
};

const GENERATION_TONE = {
  deterministic: 'info',
  llm_grounded: 'violet',
  deterministic_fallback: 'warn',
};

function NarrativeCard({ report }) {
  const generation = report.generation || {};
  return (
    <Card>
      <CardHeader
        title="Analyst narrative"
        subtitle={`Generated ${formatDateTime(report.generated_at)}`}
        icon={Sparkles}
        actions={
          <>
            <Badge tone={GENERATION_TONE[generation.path] || 'muted'} dot>
              {generation.path ? titleCase(generation.path) : 'unknown'}
            </Badge>
            <CopyButton value={report.narrative_summary} label="Copy narrative" />
            <button
              type="button"
              className="icon-btn !h-7 !w-7"
              onClick={() => downloadJson(`sentinel-report-${report.report_id}.json`, report)}
              aria-label="Download report JSON"
              title="Download report JSON"
            >
              <Download className="h-3.5 w-3.5" />
            </button>
          </>
        }
      />
      <div className="space-y-4 p-5">
        <div className="whitespace-pre-wrap rounded-xl border border-white/[0.06] bg-slate-950/40 p-4 text-xs leading-relaxed text-slate-300">
          {report.narrative_summary || 'No narrative was generated.'}
        </div>
        <div className="grid gap-2 sm:grid-cols-3">
          <div className="rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wide text-slate-500">Report ID</p>
            <p className="mt-0.5 truncate font-mono text-[10px] text-slate-300" title={report.report_id}>
              {report.report_id}
            </p>
          </div>
          <div className="rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wide text-slate-500">Model</p>
            <p className="mt-0.5 truncate text-[11px] text-slate-300">
              {generation.model || 'none (deterministic)'}
            </p>
          </div>
          <div className="rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2">
            <p className="text-[10px] uppercase tracking-wide text-slate-500">Revision</p>
            <p className="mt-0.5 font-mono text-[11px] text-slate-300">
              r{report.report_revision ?? 1} · schema {report.schema_version || '—'}
            </p>
          </div>
        </div>
        {generation.error ? (
          <p className="rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[11px] text-amber-200/80">
            LLM narration failed and the deterministic fallback was used: {generation.error}
          </p>
        ) : null}
      </div>
    </Card>
  );
}

function CoverageStatementCard({ report }) {
  return (
    <Card>
      <CardHeader
        title="Coverage statement"
        subtitle="What this report can and cannot prove"
        icon={ListChecks}
      />
      <div className="space-y-3 p-5">
        <p className="text-[11px] leading-relaxed text-slate-300">
          {report.coverage_statement || 'No coverage statement was recorded.'}
        </p>
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="flex items-center justify-between rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2">
            <span className="text-[11px] text-slate-400">Static performed</span>
            <Badge tone={report.coverage?.static_performed ? 'safe' : 'muted'}>
              {report.coverage?.static_performed ? 'yes' : 'no'}
            </Badge>
          </div>
          <div className="flex items-center justify-between rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2">
            <span className="text-[11px] text-slate-400">Dynamic performed</span>
            <Badge tone={report.coverage?.dynamic_performed ? 'safe' : 'muted'}>
              {report.coverage?.dynamic_performed ? 'yes' : 'no'}
            </Badge>
          </div>
        </div>
      </div>
    </Card>
  );
}

function RecommendationsCard({ recommendations }) {
  return (
    <Card>
      <CardHeader
        title="Recommended actions"
        subtitle={`${recommendations.length} catalog-scoped recommendation(s)`}
        icon={Wrench}
        actions={<Badge tone="muted">advisory · human review required</Badge>}
      />
      <div className="space-y-3 p-5">
        {recommendations.length ? (
          recommendations.map((recommendation, index) => (
            <div
              key={recommendation.recommendation_id}
              className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-3.5"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-start gap-2.5">
                  <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-white/10 bg-white/[0.03] font-mono text-[10px] text-slate-400">
                    {index + 1}
                  </span>
                  <div>
                    <p className="text-xs font-medium text-slate-200">{recommendation.title}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-500">
                      {recommendation.catalog_action_id}
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone={PRIORITY_TONE[recommendation.priority] || 'muted'}>
                    {titleCase(recommendation.priority || 'review')}
                  </Badge>
                  <Badge tone="muted">{titleCase(recommendation.category || 'investigate')}</Badge>
                  <Badge tone="muted">{recommendation.source}</Badge>
                </div>
              </div>

              <p className="mt-2 text-[11px] leading-relaxed text-slate-400">
                {recommendation.canonical_description}
              </p>

              {recommendation.prerequisites?.length ? (
                <div className="mt-2">
                  <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                    Prerequisites
                  </p>
                  <ul className="mt-1 space-y-0.5 text-[10px] text-slate-500">
                    {recommendation.prerequisites.map((item) => (
                      <li key={item} className="flex gap-1.5">
                        <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-slate-600" />
                        {item}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {recommendation.supporting_finding_ids?.length ? (
                <div className="mt-2 flex flex-wrap gap-1">
                  {recommendation.supporting_finding_ids.slice(0, 8).map((id) => (
                    <span
                      key={id}
                      className="rounded border border-white/[0.07] bg-slate-950/40 px-1.5 py-0.5 font-mono text-[9px] text-slate-500"
                    >
                      {truncate(id, 34)}
                    </span>
                  ))}
                </div>
              ) : null}

              <p className="mt-2 text-[9px] uppercase tracking-wide text-slate-600">
                {recommendation.review_status} · {recommendation.execution_status} · human review{' '}
                {recommendation.requires_human_review ? 'required' : 'optional'}
              </p>
            </div>
          ))
        ) : (
          <p className="rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-4 text-center text-[11px] text-slate-500">
            No catalog recommendation matched the recorded findings.
          </p>
        )}
      </div>
    </Card>
  );
}

function ClaimsCard({ claims }) {
  return (
    <Card>
      <CardHeader
        title="Grounded claims"
        subtitle="Each claim is tied back to a normalized finding"
        icon={MessageSquareQuote}
        actions={<Badge tone="info">{claims.length}</Badge>}
      />
      <div className="divide-y divide-white/[0.05]">
        {claims.length ? (
          claims.map((claim) => (
            <div key={claim.claim_id} className="px-5 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={claim.source === 'static' ? 'info' : 'violet'}>
                  {claim.source}
                </Badge>
                <Badge tone="muted">{titleCase(claim.claim_type || 'observed')}</Badge>
                <Badge tone="muted">{titleCase(claim.confidence || 'unknown')} confidence</Badge>
                <span className="ml-auto font-mono text-[9px] text-slate-600">
                  {claim.evidence_finding_ids?.[0]}
                </span>
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-slate-300">{claim.text}</p>
            </div>
          ))
        ) : (
          <p className="px-5 py-6 text-center text-xs text-slate-500">
            No claims were recorded.
          </p>
        )}
      </div>
    </Card>
  );
}

function ReferenceCard({ report }) {
  return (
    <Card>
      <CardHeader title="References" subtitle="Techniques and indicators cited by the report" icon={Fingerprint} />
      <div className="space-y-4 p-5">
        <div>
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            MITRE techniques
          </p>
          {report.techniques_referenced?.length ? (
            <div className="flex flex-wrap gap-1.5">
              {report.techniques_referenced.map((technique) => (
                <span
                  key={technique}
                  className="rounded-md border border-violet-500/25 bg-violet-500/10 px-2 py-1 font-mono text-[10px] text-violet-200"
                >
                  {technique}
                </span>
              ))}
            </div>
          ) : (
            <p className="text-[11px] text-slate-500">No techniques were referenced.</p>
          )}
        </div>

        <div>
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Indicators
          </p>
          {report.iocs_referenced?.length ? (
            <div className="flex flex-wrap gap-1.5">
              {report.iocs_referenced.map((ioc) => (
                <span
                  key={ioc}
                  className="max-w-full truncate rounded-md border border-rose-500/25 bg-rose-500/[0.08] px-2 py-1 font-mono text-[10px] text-rose-200"
                  title={ioc}
                >
                  {truncate(ioc, 56)}
                </span>
              ))}
            </div>
          ) : (
            <p className="text-[11px] text-slate-500">No indicators were referenced.</p>
          )}
        </div>

        {report.network_summary ? (
          <div className="rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-2">
            <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wide text-slate-500">
              <Network className="h-3 w-3" /> Network summary
            </p>
            <p className="mt-1 text-[10px] text-slate-400">
              capture: {report.network_summary.capture_status} · alerts:{' '}
              {report.network_summary.alerts_total ?? 0} · attribution:{' '}
              {report.network_summary.process_attribution_available ? 'available' : 'unavailable'}
            </p>
          </div>
        ) : null}
      </div>
    </Card>
  );
}

function UncertaintyCard({ notes }) {
  if (!notes?.length) return null;
  return (
    <Card>
      <CardHeader
        title="Uncertainty & limitations"
        subtitle="Read this before acting on the verdict"
        icon={AlertTriangle}
      />
      <ul className="space-y-1.5 p-5">
        {notes.map((note) => (
          <li key={note} className="flex gap-2 text-[11px] leading-relaxed text-slate-400">
            <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0 text-amber-400/70" />
            <span>{note}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export default function ReportPanel({ report }) {
  if (!report) {
    return (
      <Card>
        <CardHeader title="Report" icon={FileText} />
        <div className="p-5">
          <EmptyState
            icon={FileText}
            title="Report is not available"
            description="The backend returns the report as soon as the analysis status reaches completed."
          />
        </div>
      </Card>
    );
  }

  return (
    <div className="space-y-5">
      <NarrativeCard report={report} />

      <div className="grid gap-5 lg:grid-cols-2">
        <CoverageStatementCard report={report} />
        <ReferenceCard report={report} />
      </div>

      <Card>
        <CardHeader
          title="Evidence graph"
          subtitle={`${report.graph?.nodes?.length ?? 0} nodes · ${report.graph?.edges?.length ?? 0} relationships`}
          icon={GitBranch}
        />
        <div className="p-5">
          <GraphView
            nodes={report.graph?.nodes || []}
            edges={report.graph?.edges || []}
            emptyMessage="The report did not produce an evidence graph."
          />
        </div>
      </Card>

      <RecommendationsCard recommendations={report.recommendations || []} />
      <ClaimsCard claims={report.claims || []} />
      <UncertaintyCard notes={report.uncertainty_notes || []} />

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-white/[0.06] bg-white/[0.015] px-4 py-3 text-[10px] text-slate-500">
        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400/70" />
        <span>
          Report policy {report.recommendation_policy_version || 'unknown'} · generated{' '}
          {formatDateTime(report.generated_at)}
        </span>
        <span className={`ml-auto rounded px-1.5 py-0.5 font-mono ${TONE.muted.bg}`}>
          {report.report_id}
        </span>
      </div>
    </div>
  );
}
