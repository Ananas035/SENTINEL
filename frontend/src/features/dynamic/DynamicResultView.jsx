/**
 * Result page for a finished dynamic analysis (the sample ran inside the isolated sandbox VM).
 *
 * Opened by AnalysisResultView with the analysis object (prop: analysis), whose
 * dynamic_result field holds the backend's result. Layout, top to bottom: VerdictHeader, the
 * SandboxScreen and ProcessTree side by side, then tabs: Behavior (with SampleMetadata),
 * Network, Artifacts, MITRE ATT&CK, Coverage, Report and Raw (the full result as JSON).
 * Selecting a process in the tree or on the timeline is shared between the two panes.
 *
 * Rules: the verdict, findings and coverage come from the backend exactly as returned, and no
 * detection logic runs in the browser. This mode never shows or mixes in any static verdict.
 * The Report tab shows "No report" when the backend generated none.
 *
 * Known limit: this view was built against the planned result shape and has not yet been
 * exercised with real dynamic results, because the dynamic engine is not implemented yet.
 */
import { useState } from 'react';
import { Braces, Crosshair, FileText, Files, ListChecks, Network, Radar } from 'lucide-react';
import { EmptyState, Tabs } from '../../components/ui.jsx';
import JsonViewer from '../../components/JsonViewer.jsx';
import ReportPanel from '../report/ReportPanel.jsx';
import SampleMetadata from '../analysis/components/SampleMetadata.jsx';
import VerdictHeader from './components/VerdictHeader.jsx';
import SandboxScreen from './components/SandboxScreen.jsx';
import ProcessTree from './components/ProcessTree.jsx';
import BehaviorTab from './components/BehaviorTab.jsx';
import NetworkTab from './components/NetworkTab.jsx';
import ArtifactsTab from './components/ArtifactsTab.jsx';
import MitreTab from './components/MitreTab.jsx';
import CoverageTab from './components/CoverageTab.jsx';

export default function DynamicResultView({ analysis }) {
  const result = analysis.dynamic_result;
  const [tab, setTab] = useState('behavior');
  const [selected, setSelected] = useState(result.process_tree?.root_instance_id || null);
  const findings = result.findings || [];

  return (
    <div className="space-y-6">
      <VerdictHeader analysis={analysis} />

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
        <SandboxScreen result={result} selectedId={selected} onSelect={setSelected} />
        <ProcessTree result={result} selectedId={selected} onSelect={setSelected} />
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'behavior', label: 'Behavior', icon: ListChecks, count: findings.length },
          { id: 'network', label: 'Network', icon: Network },
          { id: 'artifacts', label: 'Artifacts', icon: Files },
          { id: 'mitre', label: 'MITRE ATT&CK', icon: Crosshair },
          { id: 'coverage', label: 'Coverage', icon: Radar },
          { id: 'report', label: 'Report', icon: FileText },
          { id: 'raw', label: 'Raw', icon: Braces },
        ]}
      />

      {tab === 'behavior' ? (
        <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_420px]">
          <BehaviorTab findings={findings} />
          <SampleMetadata analysis={analysis} />
        </div>
      ) : null}
      {tab === 'network' ? <NetworkTab network={result.network_analysis} /> : null}
      {tab === 'artifacts' ? <ArtifactsTab artifacts={result.artifacts} /> : null}
      {tab === 'mitre' ? <MitreTab findings={findings} /> : null}
      {tab === 'coverage' ? <CoverageTab coverage={result.coverage} /> : null}
      {tab === 'report' ? (
        analysis.report ? (
          <ReportPanel report={analysis.report} />
        ) : (
          <EmptyState icon={FileText} title="No report" description="No report was generated for this analysis." />
        )
      ) : null}
      {tab === 'raw' ? <JsonViewer title="Dynamic result" data={result} filename={`dynamic-${analysis.analysis_id}.json`} /> : null}
    </div>
  );
}
