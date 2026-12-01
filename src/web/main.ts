import {
  analyzeWorkflow,
  analyzeWorkflowDag,
  autoHardenWorkflow,
  toMarkdownReport,
  toSarifReport,
} from '../index.js';
import type { AutoHardenResult, Severity, WorkflowAnalysisResult, WorkflowDagReport } from '../types.js';
import { WORKFLOW_PRESETS } from './presets.js';

const presetStrip = document.getElementById('preset-strip') as HTMLElement;
const editor = document.getElementById('yaml-editor') as HTMLTextAreaElement;
const diffView = document.getElementById('diff-view') as HTMLPreElement;
const btnToggleDiff = document.getElementById('btn-toggle-diff') as HTMLButtonElement;
const btnHarden = document.getElementById('btn-harden') as HTMLButtonElement;
const btnCopyYaml = document.getElementById('btn-copy-yaml') as HTMLButtonElement;
const btnDownloadSarif = document.getElementById('btn-copy-sarif') as HTMLButtonElement;
const btnCopyMd = document.getElementById('btn-copy-md') as HTMLButtonElement;

const scoreNumEl = document.getElementById('score-num') as HTMLElement;
const scoreGradeEl = document.getElementById('score-grade') as HTMLElement;
const scoreCountsEl = document.getElementById('score-counts') as HTMLElement;
const breakdownBarsEl = document.getElementById('breakdown-bars') as HTMLElement;
const costStripEl = document.getElementById('cost-strip') as HTMLElement;
const tabCountEl = document.getElementById('tab-count') as HTMLElement;
const paneFindings = document.getElementById('pane-findings') as HTMLElement;
const paneDag = document.getElementById('pane-dag') as HTMLElement;
const paneSarif = document.getElementById('pane-sarif') as HTMLElement;

let activePresetId = WORKFLOW_PRESETS[0]!.id;
let showingDiff = false;
let lastAnalysis: WorkflowAnalysisResult | null = null;
let lastHarden: AutoHardenResult | null = null;
let lastDag: WorkflowDagReport | null = null;

function esc(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function gradeColors(score: number): { fg: string; bg: string } {
  if (score >= 90) return { fg: '#047857', bg: '#D1FAE5' };
  if (score >= 75) return { fg: '#0369A1', bg: '#E0F2FE' };
  if (score >= 55) return { fg: '#B45309', bg: '#FEF3C7' };
  return { fg: '#B91C1C', bg: '#FEE2E2' };
}

function barColor(v: number): string {
  if (v >= 90) return '#10B981';
  if (v >= 70) return '#0284C7';
  if (v >= 45) return '#F59E0B';
  return '#DC2626';
}

function renderPresets(): void {
  presetStrip.innerHTML = WORKFLOW_PRESETS.map(
    (p) => `
      <button class="preset-btn ${p.id === activePresetId ? 'active' : ''}" data-preset="${esc(p.id)}">
        <strong>${esc(p.title)}</strong>
        <span>${esc(p.subtitle)}</span>
      </button>
    `,
  ).join('');

  presetStrip.querySelectorAll<HTMLButtonElement>('[data-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = WORKFLOW_PRESETS.find((x) => x.id === btn.dataset.preset);
      if (!target) return;
      activePresetId = target.id;
      showingDiff = false;
      editor.hidden = false;
      diffView.hidden = true;
      btnToggleDiff.textContent = 'View Unified Diff';
      editor.value = target.yaml;
      renderPresets();
      runAudit();
    });
  });
}

function renderDagSvg(dag: WorkflowDagReport): string {
  if (dag.nodes.length === 0) {
    return '<p style="font-size:13px;color:var(--ink-muted);margin:8px;">No jobs found in workflow.</p>';
  }
  const width = Math.max(540, (dag.stages.length || 1) * 240 + 40);
  const maxRows = Math.max(1, ...dag.stages.map((s) => s.length));
  const height = Math.max(180, maxRows * 104 + 40);

  const nodeMap = new Map(dag.nodes.map((n) => [n.id, n]));
  const nodeW = 188;
  const nodeH = 68;

  const edgesSvg = dag.edges
    .map((e) => {
      const from = nodeMap.get(e.from);
      const to = nodeMap.get(e.to);
      if (!from || !to) return '';
      const x1 = from.x + nodeW;
      const y1 = from.y + nodeH / 2;
      const x2 = to.x;
      const y2 = to.y + nodeH / 2;
      const mx = (x1 + x2) / 2;
      const stroke = e.tainted ? '#DC2626' : '#0284C7';
      const dash = e.tainted ? 'stroke-dasharray="5,4"' : '';
      return `
        <path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="2.4" ${dash} />
        ${e.tainted ? `<text x="${mx}" y="${(y1 + y2) / 2 - 6}" text-anchor="middle" fill="#B91C1C" font-size="10" font-weight="800">TAINTED OUTPUT</text>` : ''}
      `;
    })
    .join('');

  const nodesSvg = dag.nodes
    .map((n) => {
      const borderBySev: Record<Severity | 'clean', string> = {
        critical: '#DC2626',
        high: '#EA580C',
        medium: '#F59E0B',
        low: '#0284C7',
        clean: '#10B981',
      };
      const stroke = borderBySev[n.maxSeverity];
      const matrixTag = n.matrixFactor > 1 ? ` · x${n.matrixFactor}` : '';
      return `
        <g transform="translate(${n.x}, ${n.y})">
          <rect width="${nodeW}" height="${nodeH}" rx="12" fill="#FFFFFF" stroke="${stroke}" stroke-width="2" />
          <text x="12" y="23" font-size="13" font-weight="800" fill="#0F172A">${esc(n.id.slice(0, 22))}</text>
          <text x="12" y="40" font-size="11" fill="#475569">${esc(n.runner)}${esc(matrixTag)}</text>
          <text x="12" y="57" font-size="11" font-weight="700" fill="${stroke}">${n.findingCount} finding(s) · ~${n.estimatedMinutes}m</text>
        </g>
      `;
    })
    .join('');

  return `
    <svg viewBox="0 0 ${width} ${height}" width="100%" style="max-height:360px;">
      ${edgesSvg}
      ${nodesSvg}
    </svg>
    <div style="margin-top:8px;font-size:12px;color:var(--ink-muted);">
      ${dag.hasCycle ? `<strong style="color:#DC2626;">Cycle detected: ${esc(dag.cyclePath.join(' -> '))}</strong> · ` : ''}
      ${dag.danglingNeeds.length ? `<strong style="color:#DC2626;">Missing dependencies: ${dag.danglingNeeds.map((d) => `${esc(d.jobId)}->${esc(d.missingDep)}`).join(', ')}</strong>` : 'DAG validated cleanly across ' + dag.stages.length + ' stage(s).'}
    </div>
  `;
}

function jumpToLine(lineNo: number): void {
  if (showingDiff) {
    showingDiff = false;
    editor.hidden = false;
    diffView.hidden = true;
    btnToggleDiff.textContent = 'View Unified Diff';
  }
  const lines = editor.value.split('\n');
  let offset = 0;
  for (let i = 0; i < Math.min(lineNo - 1, lines.length); i++) {
    offset += lines[i]!.length + 1;
  }
  const lineLen = lines[Math.max(0, lineNo - 1)]?.length ?? 0;
  editor.focus();
  editor.setSelectionRange(offset, offset + lineLen);
}

function runAudit(): void {
  const src = editor.value;
  lastAnalysis = analyzeWorkflow(src, '.github/workflows/ci.yml');
  lastHarden = autoHardenWorkflow(src, '.github/workflows/ci.yml');
  lastDag = analyzeWorkflowDag(lastAnalysis.document, lastAnalysis.findings, lastAnalysis.taintGraph.taintedJobOutputs);

  const colors = gradeColors(lastAnalysis.score);
  scoreNumEl.textContent = String(lastAnalysis.score);
  scoreNumEl.style.color = colors.fg;
  scoreGradeEl.textContent = `Grade ${lastAnalysis.grade}`;
  scoreGradeEl.style.color = colors.fg;
  scoreGradeEl.style.background = colors.bg;
  scoreCountsEl.textContent = `${lastAnalysis.summary.total} finding(s) (${lastAnalysis.summary.critical} critical)`;
  tabCountEl.textContent = String(lastAnalysis.summary.total);

  const bd = lastAnalysis.breakdown;
  const rows: Array<[string, number]> = [
    ['Supply Chain', bd.supplyChain],
    ['Injection Safety', bd.injectionSafety],
    ['Least Privilege', bd.leastPrivilege],
    ['Resilience', bd.operationalResilience],
  ];
  breakdownBarsEl.innerHTML = rows
    .map(
      ([label, val]) => `
        <div class="bar-row">
          <span>${label}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${val}%;background:${barColor(val)};"></div></div>
          <span>${val}</span>
        </div>
      `,
    )
    .join('');

  costStripEl.innerHTML = `
    <div class="metric-pill"><small>Est. Runner Time</small><strong>${lastDag.totalEstimatedMinutes} min/run</strong></div>
    <div class="metric-pill"><small>Per-Run Cost</small><strong>$${lastDag.totalEstimatedCostUsd.toFixed(3)}</strong></div>
    <div class="metric-pill"><small>300 Runs / Month</small><strong>$${lastDag.monthlyEstimate300RunsUsd.toFixed(2)}</strong></div>
  `;

  if (lastAnalysis.findings.length === 0) {
    paneFindings.innerHTML = `
      <div style="padding:18px;text-align:center;border-radius:14px;background:#ECFDF5;border:1px solid #A7F3D0;color:#065F46;font-weight:700;">
        100/100 Clean! Zero supply-chain or expression-injection risks detected.
      </div>
    `;
  } else {
    paneFindings.innerHTML = lastAnalysis.findings
      .map(
        (f) => `
          <div class="finding-card sev-${f.severity}" data-line="${f.line}">
            <div class="finding-top">
              <span class="badge b-${f.severity}">${f.severity}</span>
              <span>${esc(f.ruleId)}</span>
              <span style="color:var(--ink-muted);">${esc(f.cwe)} · L${f.line}</span>
              ${f.autoFixable ? '<span class="badge" style="background:#D1FAE5;color:#047857;">Auto-Fix</span>' : ''}
            </div>
            <div style="font-weight:700;font-size:13px;margin-top:4px;">${esc(f.title)}</div>
            <p class="finding-msg">${esc(f.message)}</p>
            ${f.taintPath && f.taintPath.length > 0 ? `<div class="taint-chain">Taint Flow: ${esc(f.taintPath.join(' -> '))}</div>` : ''}
          </div>
        `,
      )
      .join('');

    paneFindings.querySelectorAll<HTMLElement>('[data-line]').forEach((card) => {
      card.addEventListener('click', () => jumpToLine(Number(card.dataset.line ?? '1')));
    });
  }

  paneDag.innerHTML = renderDagSvg(lastDag);
  paneSarif.textContent = JSON.stringify(toSarifReport(lastAnalysis, '1.0.0'), null, 2);
  diffView.textContent = lastHarden.diff || '# No auto-fixable changes needed — workflow already hardened!';
}

function flash(btn: HTMLButtonElement, msg: string): void {
  const orig = btn.textContent ?? '';
  btn.textContent = msg;
  setTimeout(() => {
    btn.textContent = orig;
  }, 1400);
}

editor.addEventListener('input', runAudit);

btnToggleDiff.addEventListener('click', () => {
  showingDiff = !showingDiff;
  editor.hidden = showingDiff;
  diffView.hidden = !showingDiff;
  btnToggleDiff.textContent = showingDiff ? 'Back to YAML Editor' : 'View Unified Diff';
});

btnHarden.addEventListener('click', () => {
  if (!lastHarden) return;
  editor.value = lastHarden.hardenedYaml;
  showingDiff = false;
  editor.hidden = false;
  diffView.hidden = true;
  btnToggleDiff.textContent = 'View Unified Diff';
  const count = lastHarden.appliedFixes.length;
  runAudit();
  flash(btnHarden, count > 0 ? `Applied ${count} fix(es)!` : 'Already hardened');
});

btnCopyYaml.addEventListener('click', () => {
  navigator.clipboard.writeText(editor.value).then(() => flash(btnCopyYaml, 'Copied YAML!'));
});

btnDownloadSarif.addEventListener('click', () => {
  if (!lastAnalysis) return;
  const sarif = JSON.stringify(toSarifReport(lastAnalysis, '1.0.0'), null, 2);
  const blob = new Blob([sarif], { type: 'application/sarif+json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'actions-aegis.sarif';
  a.click();
  URL.revokeObjectURL(a.href);
  flash(btnDownloadSarif, 'Downloaded!');
});

btnCopyMd.addEventListener('click', () => {
  if (!lastAnalysis) return;
  navigator.clipboard.writeText(toMarkdownReport(lastAnalysis)).then(() => flash(btnCopyMd, 'Copied MD!'));
});

document.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const tab = btn.dataset.tab;
    paneFindings.hidden = tab !== 'findings';
    paneDag.hidden = tab !== 'dag';
    paneSarif.hidden = tab !== 'sarif';
  });
});

editor.value = WORKFLOW_PRESETS[0]!.yaml;
renderPresets();
runAudit();
