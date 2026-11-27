/**
 * Page to start a static analysis (route /analyze/static): upload a sample to be inspected
 * without running it.
 *
 * It fills the shared NewAnalysisLayout with the static-only settings: a note that the required
 * analyzers are always on (a missing one lowers coverage instead of producing a clean result)
 * and a toggle to generate a report. Submitting goes through useSubmitAnalysis('static').
 * The side panel describes what runs and what the result looks like: a Static Threat Score from
 * 0 to 100 and a verdict tier (benign-leaning, suspicious, malicious-leaning or insufficient
 * evidence), with a reminder that static findings show what a file can do, not what it did.
 *
 * Limit: the "What runs" list is fixed text written in this file. It lists five items and does
 * not yet mention the YARA, capa, Authenticode and string/IOC analyzers that the backend also
 * runs, so it should be updated when the analyzer set changes.
 */
import { useState } from 'react';
import { CheckCircle2, FileSearch, ShieldCheck } from 'lucide-react';
import NewAnalysisLayout from './components/NewAnalysisLayout.jsx';
import { useSubmitAnalysis } from './useSubmitAnalysis.js';
import Toggle from '../../components/Toggle.jsx';
import { Badge, Card, CardHeader } from '../../components/ui.jsx';

const ANALYZERS = [
  ['File identification + hashes', 'Magic-byte type check, MD5 / SHA-1 / SHA-256', true],
  ['PE structure (pefile)', 'Headers, sections, imports, timestamps', true],
  ['Detect It Easy', 'Compiler, linker, packer and protector signatures', true],
  ['Section entropy', 'Reported separately from packer signatures', true],
  ['Deterministic scoring', 'Fixed, versioned formula; no machine learning', true],
];

export default function StaticNewPage() {
  const { submit, uploading, progress, error, clearError } = useSubmitAnalysis('static');
  const [file, setFile] = useState(null);
  const [generateReport, setGenerateReport] = useState(true);

  return (
    <NewAnalysisLayout
      icon={FileSearch}
      title="Static analysis"
      subtitle="Inspect a file without ever running it."
      file={file}
      onFile={setFile}
      uploading={uploading}
      progress={progress}
      error={error}
      onDismissError={clearError}
      submitLabel="Start static analysis"
      submit={() => submit(file, { generate_report: generateReport })}
      settings={
        <>
          <div>
            <span className="label">Required analyzers</span>
            <p className="text-xs text-slate-400">
              Always on. A missing required analyzer lowers coverage instead of silently producing a clean result.
            </p>
          </div>
          <Toggle
            checked={generateReport}
            onChange={setGenerateReport}
            label="Generate report"
            hint="Deterministic report with evidence graph. Optional local-LLM narration is configured server-side."
          />
        </>
      }
      side={
        <>
          <Card>
            <CardHeader title="What runs" icon={ShieldCheck} />
            <ul className="divide-y divide-white/[0.07]">
              {ANALYZERS.map(([name, desc]) => (
                <li key={name} className="flex items-start gap-3 px-5 py-3">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
                  <div>
                    <p className="text-sm font-medium text-slate-100">{name}</p>
                    <p className="text-xs text-slate-400">{desc}</p>
                  </div>
                </li>
              ))}
            </ul>
          </Card>
          <Card className="p-5">
            <Badge tone="info">Result</Badge>
            <p className="mt-3 text-sm text-slate-300">
              A <strong className="text-white">Static Threat Score (0–100)</strong> and a verdict tier:
              benign-leaning, suspicious, malicious-leaning or insufficient evidence.
            </p>
            <p className="mt-2 text-xs text-slate-400">
              Static findings show what a file <em>can</em> do, not what it did. Run a dynamic analysis to observe behaviour.
            </p>
          </Card>
        </>
      }
    />
  );
}
