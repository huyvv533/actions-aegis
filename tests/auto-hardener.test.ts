import { describe, expect, it } from 'vitest';
import { autoHardenWorkflow } from '../src/index.js';

describe('Lossless Auto-Hardening Codemod Engine', () => {
  it('pins action SHAs, enforces permissions, adds persist-credentials & timeouts, and neutralizes run injections', () => {
    const vulnerable = `name: Hardening Target

on:
  pull_request:
    branches: [main]

concurrency:
  group: pr-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      # Keep this comment intact
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Greet PR author
        run: |
          echo "PR: \${{ github.event.pull_request.title }}"
`;

    const res = autoHardenWorkflow(vulnerable, '.github/workflows/pr.yml');

    expect(res.beforeAnalysis.score).toBeLessThan(res.afterAnalysis.score);
    expect(res.afterAnalysis.score).toBe(100);
    expect(res.afterAnalysis.grade).toBe('A+');
    expect(res.afterAnalysis.summary.total).toBe(0);

    expect(res.hardenedYaml).toContain('# Keep this comment intact');
    expect(res.hardenedYaml).toContain('actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4');
    expect(res.hardenedYaml).toContain('actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4');
    expect(res.hardenedYaml).toContain('persist-credentials: false');
    expect(res.hardenedYaml).toContain('timeout-minutes: 30');
    expect(res.hardenedYaml).toContain('permissions:\n  contents: read');
    expect(res.hardenedYaml).toContain('AEGIS_INPUT_');
    expect(res.diff).toContain('--- a/.github/workflows/pr.yml');
    expect(res.diff).toContain('+++ b/.github/workflows/pr.yml');

    // Verify strict idempotency on second pass
    const secondPass = autoHardenWorkflow(res.hardenedYaml, '.github/workflows/pr.yml');
    expect(secondPass.appliedFixes).toHaveLength(0);
    expect(secondPass.diff).toBe('');
  });
});
