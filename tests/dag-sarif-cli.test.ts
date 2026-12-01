import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import {
  analyzeWorkflow,
  analyzeWorkflowDag,
  toMarkdownReport,
  toSarifReport,
} from '../src/index.js';

describe('DAG Cost Analyzer, SARIF 2.1.0 & Self-Dogfooding CI Audit', () => {
  it('computes topological stages, runner costs, and Mermaid graph', () => {
    const yaml = `on: push
permissions:
  contents: read
concurrency:
  group: ci
  cancel-in-progress: true
jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
      - run: npm test
  matrix_mac:
    needs: lint
    runs-on: macos-latest
    timeout-minutes: 20
    strategy:
      matrix:
        node: [20, 22]
        arch: [arm64, x64]
    steps:
      - run: npm run build
`;
    const res = analyzeWorkflow(yaml);
    const dag = analyzeWorkflowDag(res.document, res.findings);
    expect(dag.hasCycle).toBe(false);
    expect(dag.stages).toEqual([['lint'], ['matrix_mac']]);
    expect(dag.nodes.find((n) => n.id === 'matrix_mac')?.matrixFactor).toBe(4);
    expect(dag.totalEstimatedCostUsd).toBeGreaterThan(0.5);
    expect(dag.mermaidDiagram).toContain('lint --> matrix_mac');

    const sarif = toSarifReport(res) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]!.results).toHaveLength(0);

    const md = toMarkdownReport(res);
    expect(md).toContain('100/100 (A+)');
  });

  it('audits actions-aegis own .github/workflows/ci.yml at 100/100 (A+)', () => {
    const ciPath = path.resolve(process.cwd(), '.github/workflows/ci.yml');
    const ciYaml = fs.readFileSync(ciPath, 'utf8');
    const res = analyzeWorkflow(ciYaml, '.github/workflows/ci.yml');
    expect(res.findings).toEqual([]);
    expect(res.score).toBe(100);
    expect(res.grade).toBe('A+');
  });

  it('runs CLI binary cleanly on built dist-lib/index.js when compiled', () => {
    const cliPath = path.resolve(process.cwd(), 'bin/actions-aegis.mjs');
    const distIndex = path.resolve(process.cwd(), 'dist-lib/index.js');
    if (!fs.existsSync(distIndex)) return;
    const out = execFileSync('node', [cliPath, 'scan', '.github/workflows/ci.yml', '--fail-on', 'low'], {
      encoding: 'utf8',
    });
    expect(out).toContain('Score: 100/100 (A+)');
  });
});
