import { describe, expect, it } from 'vitest';
import { compileWorkflowIR, parseYamlAst } from '../src/index.js';

describe('YAML AST parser & Workflow IR compiler', () => {
  it('parses block scalars, inline arrays, inline maps, and preserves 1-based line numbers', () => {
    const yaml = `name: Sample CI

on: [push, pull_request]

permissions: { contents: read }

jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    strategy:
      matrix:
        node: [20, 22]
        os: [ubuntu-latest, windows-latest]
    steps:
      - id: test
        uses: actions/checkout@v4
        with:
          persist-credentials: false
      - name: Run tests
        run: |
          echo "hello"
          npm test
`;
    const ast = parseYamlAst(yaml);
    expect(ast.kind).toBe('map');
    const doc = compileWorkflowIR(yaml, '.github/workflows/sample.yml');
    expect(doc.name).toBe('Sample CI');
    expect(doc.triggers.map((t) => t.name)).toEqual(['push', 'pull_request']);
    expect(doc.topPermissions instanceof Map).toBe(true);
    expect((doc.topPermissions as Map<string, string>).get('contents')).toBe('read');
    expect(doc.jobs).toHaveLength(1);
    const build = doc.jobs[0]!;
    expect(build.matrixFactor).toBe(4);
    expect(build.timeoutMinutes).toBe(20);
    expect(build.steps).toHaveLength(2);
    expect(build.steps[0]!.uses).toBe('actions/checkout@v4');
    expect(build.steps[0]!.usesLine).toBe(17);
    expect(build.steps[1]!.run).toContain('npm test');
  });

  it('handles quoted values, comments with hashes, and missing triggers gracefully', () => {
    const yaml = `jobs:
  ping:
    runs-on: "ubuntu-latest" # runner #note
    steps:
      - run: echo "ok # inside quotes"
`;
    const doc = compileWorkflowIR(yaml);
    expect(doc.parseWarnings.length).toBe(1);
    expect(doc.jobs[0]!.runsOn).toEqual(['ubuntu-latest']);
    expect(doc.jobs[0]!.steps[0]!.run).toContain('ok # inside quotes');
  });
});
