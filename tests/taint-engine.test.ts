import { describe, expect, it } from 'vitest';
import {
  analyzeWorkflow,
  buildTaintGraph,
  compileWorkflowIR,
  normalizeExpressionSyntax,
} from '../src/index.js';

describe('Multi-hop ${{ }} Taint-Flow Engine', () => {
  it('normalizes bracket property access and detects direct untrusted sources', () => {
    expect(normalizeExpressionSyntax("github.event.pull_request['title']")).toBe(
      'github.event.pull_request.title',
    );

    const yaml = `on: pull_request
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "Title: \${{ github.event.pull_request['title'] }}"
`;
    const res = analyzeWorkflow(yaml);
    const inj = res.findings.filter((f) => f.ruleId === 'AEGIS-002');
    expect(inj).toHaveLength(1);
    expect(inj[0]!.severity).toBe('critical');
    expect(inj[0]!.taintPath).toEqual(['github.event.pull_request.title']);
  });

  it('tracks inter-step $GITHUB_OUTPUT and cross-job needs.<job>.outputs.<key> taint paths', () => {
    const yaml = `name: Multi-Hop Taint
on: issue_comment
permissions:
  contents: read
jobs:
  extract:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    outputs:
      body_out: \${{ steps.reader.outputs.comment_val }}
    steps:
      - id: reader
        run: echo "comment_val=\${{ github.event.comment.body }}" >> "$GITHUB_OUTPUT"
      - name: Downstream step taint consumer
        run: ./notify.sh "\${{ steps.reader.outputs.comment_val }}"

  deploy:
    needs: extract
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "\${{ needs.extract.outputs.body_out }}"
`;
    const doc = compileWorkflowIR(yaml);
    const graph = buildTaintGraph(doc);
    expect(graph.stepOutputsTainted.has('extract::reader::comment_val')).toBe(true);
    expect(graph.jobOutputsTainted.has('extract::body_out')).toBe(true);

    const res = analyzeWorkflow(yaml);
    const aegis002 = res.findings.filter((f) => f.ruleId === 'AEGIS-002');
    // reader step + downstream step + downstream deploy job = 3 occurrences
    expect(aegis002.length).toBeGreaterThanOrEqual(3);
    const crossJob = aegis002.find((f) => f.jobId === 'deploy');
    expect(crossJob).toBeDefined();
    expect(crossJob!.taintPath!.some((p) => p.includes('needs.extract.outputs.body_out'))).toBe(true);
  });
});
