/**
 * Display helpers and presentation tables shared by the UI. Pure functions, no network calls.
 *
 * Formatters: formatBytes, formatDateTime, relativeTime, formatDuration, truncate,
 * truncateMiddle and titleCase. Missing or invalid input gives a dash (or empty text), never
 * "NaN".
 * Tables: MODE_META (static and dynamic labels), VERDICT_META with verdictMeta (label, colour
 * tone and a short note for each verdict the backend can return, plus a neutral fallback for
 * an unknown one), STATUS_META (run status), STAGE_LABELS with stageLabel (pipeline stage
 * names), TONE (Tailwind classes for each colour tone) and stepsForMode (the ordered stages
 * of a run in each mode).
 * Helpers: resolveVerdict (reads the static or dynamic verdict out of an analysis),
 * severityTone, severityLabel, threatScoreTone and entropyTone (colour choice only),
 * sourcesFromCoverage, downloadJson and copyText (clipboard, with a fallback).
 * Rule: no detection logic lives here. Verdicts and scores come from the backend, and these
 * functions only choose labels and colours. The score and entropy colour bands in this file
 * are cosmetic and are not the backend's scoring thresholds.
 */
export function formatBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) return '—';
  if (value === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const index = Math.min(
    Math.floor(Math.log(value) / Math.log(1024)),
    units.length - 1,
  );
  const scaled = value / 1024 ** index;
  const decimals = index === 0 ? 0 : scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2;
  return `${scaled.toFixed(decimals)} ${units[index]}`;
}

export function parseDateTime(value) {
  if (value === null || value === undefined || value === '') return null;
  const hasTimezone = typeof value === 'string' && /(?:Z|[+-]\d{2}(?::?\d{2})?)$/i.test(value);
  const normalized =
    typeof value === 'string' && value.includes('T') && !hasTimezone ? `${value}Z` : value;
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDateTime(value) {
  const date = parseDateTime(value);
  if (!date) return '—';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function relativeTime(value) {
  const date = parseDateTime(value);
  if (!date) return '—';
  const diff = Date.now() - date.getTime();
  if (diff < 0) return 'just now';
  const seconds = Math.floor(diff / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return formatDateTime(value);
}

export function formatDuration(ms) {
  const value = Number(ms);
  if (!Number.isFinite(value) || value < 0) return '—';
  const totalSeconds = Math.floor(value / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) return `${hours}h ${minutes}m ${seconds}s`;
  if (minutes > 0) return `${minutes}m ${seconds}s`;
  return `${seconds}s`;
}

export function truncateMiddle(value, head = 10, tail = 8) {
  const text = String(value ?? '');
  if (text.length <= head + tail + 1) return text;
  return `${text.slice(0, head)}…${text.slice(-tail)}`;
}

export function truncate(value, max = 96) {
  const text = String(value ?? '');
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

export function titleCase(value) {
  return String(value ?? '')
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (char) => char.toUpperCase())
    .trim();
}

export const MODE_META = {
  static: {
    label: 'Static analysis',
    short: 'Static',
    description: 'Inspect the file without running it: structure, entropy, imports, signatures.',
  },
  dynamic: {
    label: 'Dynamic analysis',
    short: 'Dynamic',
    description:
      'Restore and boot an isolated Windows VM, stage and verify the sample, run preflight/execution or manual inspection, collect Sysmon telemetry if configured, then clean up and power the VM off.',
  },
};

export const VERDICT_META = {
  malicious_leaning: {
    label: 'Malicious leaning',
    tone: 'danger',
    note: 'Static heuristics place this sample in the high-risk band.',
  },
  malicious: {
    label: 'Malicious',
    tone: 'danger',
    note: 'The sandbox observed behaviour attributed to a malicious host rule.',
  },
  suspicious: {
    label: 'Suspicious',
    tone: 'warn',
    note: 'At least one reviewed signal warrants analyst attention.',
  },
  benign_leaning: {
    label: 'Benign leaning',
    tone: 'safe',
    note: 'No high-risk static signals were recorded.',
  },
  no_threats_detected: {
    label: 'No threats detected',
    tone: 'safe',
    note: 'The coverage gate passed and no qualifying host rule matched.',
  },
  insufficient_evidence: {
    label: 'Insufficient evidence',
    tone: 'muted',
    note: 'Required analyzers did not complete — this is not a clean verdict.',
  },
  inconclusive: {
    label: 'Inconclusive',
    tone: 'muted',
    note: 'The dynamic coverage gate failed — treat the result as unproven.',
  },
};

export const TONE = {
  danger: {
    text: 'text-rose-300',
    softText: 'text-rose-200',
    bg: 'bg-rose-500/10',
    border: 'border-rose-500/30',
    solid: 'bg-rose-500',
    dot: 'bg-rose-400',
    ring: '#fb7185',
    gradient: 'from-rose-500/20 via-rose-500/5 to-transparent',
  },
  warn: {
    text: 'text-amber-300',
    softText: 'text-amber-200',
    bg: 'bg-amber-500/10',
    border: 'border-amber-500/30',
    solid: 'bg-amber-400',
    dot: 'bg-amber-400',
    ring: '#fbbf24',
    gradient: 'from-amber-500/20 via-amber-500/5 to-transparent',
  },
  safe: {
    text: 'text-emerald-300',
    softText: 'text-emerald-200',
    bg: 'bg-emerald-500/10',
    border: 'border-emerald-500/30',
    solid: 'bg-emerald-400',
    dot: 'bg-emerald-400',
    ring: '#34d399',
    gradient: 'from-emerald-500/20 via-emerald-500/5 to-transparent',
  },
  info: {
    text: 'text-cyan-300',
    softText: 'text-cyan-200',
    bg: 'bg-cyan-500/10',
    border: 'border-cyan-500/30',
    solid: 'bg-cyan-400',
    dot: 'bg-cyan-400',
    ring: '#22d3ee',
    gradient: 'from-cyan-500/20 via-cyan-500/5 to-transparent',
  },
  violet: {
    text: 'text-violet-300',
    softText: 'text-violet-200',
    bg: 'bg-violet-500/10',
    border: 'border-violet-500/30',
    solid: 'bg-violet-400',
    dot: 'bg-violet-400',
    ring: '#a78bfa',
    gradient: 'from-violet-500/20 via-violet-500/5 to-transparent',
  },
  muted: {
    text: 'text-slate-400',
    softText: 'text-slate-300',
    bg: 'bg-slate-500/10',
    border: 'border-slate-500/30',
    solid: 'bg-slate-500',
    dot: 'bg-slate-500',
    ring: '#64748b',
    gradient: 'from-slate-500/15 via-slate-500/5 to-transparent',
  },
};

export function verdictMeta(verdict) {
  return (
    VERDICT_META[verdict] || {
      label: verdict ? titleCase(verdict) : 'Unknown',
      tone: 'muted',
      note: 'No verdict information is available yet.',
    }
  );
}

export const STATUS_META = {
  queued: { label: 'Queued', tone: 'muted' },
  running: { label: 'Running', tone: 'info' },
  completed: { label: 'Completed', tone: 'safe' },
  failed: { label: 'Failed', tone: 'danger' },
};

export const STAGE_LABELS = {
  queued: 'Queued',
  starting: 'Starting pipeline',
  static_analysis: 'Static analysis',
  static_complete: 'Static analysis complete',
  dynamic_analysis: 'Dynamic analysis',
  vm_prepare: 'Preparing sandbox',
  reverting_snapshot: 'Reverting VM snapshot',
  starting_vm: 'Starting virtual machine',
  waiting_for_tools: 'Waiting for VMware Tools',
  staging_sample: 'Staging sample in guest',
  verifying_hash: 'Verifying sample hash',
  execution_preflight: 'Running safety preflight',
  starting_collector: 'Starting guest collector',
  executing_sample: 'Executing sample in guest',
  awaiting_app_window: 'Waiting for the application window',
  observing_execution: 'Observing automated execution',
  inspection_window: 'Manual inspection window',
  collecting_telemetry: 'Collecting guest telemetry',
  cleaning_up: 'Cleaning up sandbox',
  dynamic_complete: 'Dynamic run complete',
  reporting: 'Generating report',
  engine_unavailable: 'Engine not installed',
  completed: 'Completed',
  failed: 'Failed',
};

export function stageLabel(stage) {
  return STAGE_LABELS[stage] || titleCase(stage || 'unknown');
}

const DYNAMIC_STEPS = [
  'vm_prepare',
  'reverting_snapshot',
  'starting_vm',
  'waiting_for_tools',
  'staging_sample',
  'verifying_hash',
  'execution_preflight',
  'starting_collector',
  'executing_sample',
  'awaiting_app_window',
  'inspection_window',
  'collecting_telemetry',
  'cleaning_up',
  'dynamic_complete',
];

const DYNAMIC_NO_EXECUTION_STEPS = [
  'vm_prepare',
  'reverting_snapshot',
  'starting_vm',
  'waiting_for_tools',
  'staging_sample',
  'verifying_hash',
  'cleaning_up',
  'dynamic_complete',
];

const STATIC_STEPS = ['static_analysis', 'static_complete'];

export function stepsForMode(mode, { executionEnabled = true } = {}) {
  if (mode === 'dynamic') {
    // The full execution timeline is shown from the first render, so the UI never grows or
    // reorders a shorter pre-execution list into the execution one. Only a deployment with
    // execution disabled server-side gets the shorter staging-only timeline.
    const steps = executionEnabled === false ? DYNAMIC_NO_EXECUTION_STEPS : DYNAMIC_STEPS;
    return ['queued', ...steps, 'completed'];
  }
  const steps = ['queued', 'starting'];
  if (mode === 'static') steps.push(...STATIC_STEPS);
  steps.push('reporting', 'completed');
  return steps;
}

export function resolveVerdict(analysis) {
  const staticResult = analysis?.static_result;
  const dynamicResult = analysis?.dynamic_result;
  const key =
    analysis?.mode === 'dynamic' ? dynamicResult?.dynamic_verdict : staticResult?.static_verdict;
  if (!key) return null;
  const meta = verdictMeta(key);
  return {
    key,
    label: meta.label,
    tone: meta.tone,
    description: meta.note,
    score: analysis.mode === 'static' ? staticResult?.scoring?.static_threat_score : undefined,
  };
}

export function severityTone(finding) {
  if (!finding) return 'muted';
  const dynamic = String(finding.severity || '').toLowerCase();
  if (dynamic === 'critical' || dynamic === 'high') return 'danger';
  if (dynamic === 'medium') return 'warn';
  if (dynamic === 'low') return 'info';
  if (finding.verdict_effect === 'malicious') return 'danger';
  if (finding.verdict_effect === 'suspicious') return 'warn';

  const score = Number(finding.severity_contribution);
  if (Number.isFinite(score)) {
    if (score >= 25) return 'danger';
    if (score >= 10) return 'warn';
    if (score > 0) return 'info';
  }
  return 'muted';
}

export function severityLabel(finding) {
  if (!finding) return 'none';
  if (finding.severity) return titleCase(finding.severity);
  const score = Number(finding.severity_contribution);
  if (Number.isFinite(score) && score > 0) return `+${score}`;
  if (finding.verdict_effect && finding.verdict_effect !== 'none') {
    return titleCase(finding.verdict_effect);
  }
  return 'info';
}

export function threatScoreTone(score) {
  const value = Number(score);
  if (!Number.isFinite(value)) return 'muted';
  if (value >= 70) return 'danger';
  if (value >= 40) return 'warn';
  return 'safe';
}

export function entropyTone(entropy) {
  const value = Number(entropy);
  if (!Number.isFinite(value)) return 'muted';
  if (value >= 7.2) return 'danger';
  if (value >= 6.5) return 'warn';
  return 'info';
}

export function sourcesFromCoverage(coverage) {
  const sources = coverage?.sources || {};
  return Object.entries(sources).map(([key, value]) => ({
    key,
    label: titleCase(key),
    value: String(value || 'unknown'),
  }));
}

export function downloadJson(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: 'application/json',
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function copyText(value) {
  const text = String(value ?? '');
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  document.execCommand('copy');
  area.remove();
}
