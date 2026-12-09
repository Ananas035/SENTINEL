/**
 * Verdict banner at the top of the dynamic result page.
 *
 * Prop: analysis (with its dynamic_result). It shows the dynamic verdict headline in a colour
 * tone (from dynamicMeta.js), the file name, whether the VM was cleaned up ("clean" is green,
 * any other value is red) and the processing status. Chips show the guest OS and that the
 * sample was not executed. Below are the backend's verdict reasons, the SHA-256 with a copy
 * button and the analysis ID.
 *
 * The verdict is the backend's. An unrecognised verdict value is shown as "Inconclusive" rather
 * than guessed, and missing fields show "unknown" or a dash. There is no numeric score and no
 * static verdict here: dynamic and static results are independent.
 */
import { Activity, MonitorCog, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { Badge, CopyButton } from '../../../components/ui.jsx';
import { titleCase, TONE, truncateMiddle } from '../../../lib/format.js';
import { DYNAMIC_VERDICT_UI } from '../dynamicMeta.js';

const ICON = { danger: ShieldAlert, warn: ShieldAlert, safe: ShieldCheck, muted: ShieldQuestion };

function Chip({ icon: Icon, children }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-white/[0.05] px-2.5 py-1 text-xs text-slate-200">
      <Icon className="h-3.5 w-3.5 text-slate-400" />
      {children}
    </span>
  );
}

export default function VerdictHeader({ analysis }) {
  const result = analysis.dynamic_result;
  const ui = DYNAMIC_VERDICT_UI[result.dynamic_verdict] || DYNAMIC_VERDICT_UI.inconclusive;
  const tone = TONE[ui.tone];
  const Icon = ICON[ui.tone];
  const env = result.environment || {};
  const execution = result.execution;
  const preflight = result.preflight;
  const telemetry = result.telemetry;

  const executionLabel =
    execution && execution.status && execution.status !== 'not_executed'
      ? `Execution: ${titleCase(execution.status)}`
      : 'Sample not executed';

  return (
    <section className={`card overflow-hidden border ${tone.border}`}>
      <div className="flex">
        <div className={`flex w-24 shrink-0 items-center justify-center ${tone.bg} sm:w-32`}>
          <Icon className={`h-10 w-10 sm:h-12 sm:w-12 ${tone.text}`} />
        </div>
        <div className={`min-w-0 flex-1 bg-gradient-to-r ${tone.gradient} p-5 sm:p-6`}>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-400">Dynamic verdict</p>
              <h1 className={`text-2xl font-semibold tracking-tight sm:text-3xl ${tone.text}`}>{ui.headline}</h1>
              <p className="mt-1 truncate text-sm text-slate-300" title={analysis.original_filename}>
                {analysis.original_filename}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {analysis.vm_quarantined ? (
                <Badge tone="danger" dot>VM quarantined</Badge>
              ) : null}
              <Badge tone={result.cleanup_status === 'clean' ? 'safe' : 'danger'} dot>
                VM {result.cleanup_status || 'unknown'}
              </Badge>
              <Badge tone={result.processing_status === 'complete' ? 'safe' : 'warn'} dot>
                processing {result.processing_status || 'unknown'}
              </Badge>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap gap-2">
            <Chip icon={MonitorCog}>{titleCase(env.guest_os || 'windows')} guest</Chip>
            <Chip icon={Activity}>{executionLabel}</Chip>
            {result.stop_reason ? (
              <Chip icon={Activity}>Stop: {titleCase(result.stop_reason)}</Chip>
            ) : null}
            {preflight ? (
              <Chip icon={ShieldCheck}>Preflight: {titleCase(preflight.status)}</Chip>
            ) : null}
            {telemetry ? (
              <Chip icon={Activity}>Telemetry: {titleCase(telemetry.status)}</Chip>
            ) : null}
          </div>

          {result.verdict_reasons?.length ? (
            <ul className="mt-4 space-y-1.5">
              {result.verdict_reasons.map((r, idx) => (
                <li key={idx} className="text-sm text-slate-200">
                  {typeof r === 'string' ? (
                    r
                  ) : (
                    <>
                      <span className="font-medium">{titleCase(r.reason_code)}</span>
                      {r.text ? <span className="text-slate-400"> — {r.text}</span> : null}
                    </>
                  )}
                </li>
              ))}
            </ul>
          ) : null}

          <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-slate-400">
            <span className="inline-flex items-center gap-1">
              SHA-256 {truncateMiddle(analysis.hashes?.sha256 || '', 12, 8)}
              <CopyButton value={analysis.hashes?.sha256 || ''} label="Copy SHA-256" />
            </span>
            <span>{analysis.analysis_id}</span>
          </div>
        </div>
      </div>
    </section>
  );
}
