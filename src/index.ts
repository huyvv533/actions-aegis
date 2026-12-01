import { compileWorkflowIR } from './parser/workflow-ir.js';
import { evaluateSecurityRules } from './rules/rule-engine.js';
import type { WorkflowAnalysisResult } from './types.js';

export * from './types.js';
export { PINNED_ACTIONS_REGISTRY, resolvePinnedSha } from './data/pinned-actions.js';
export { parseYamlAst, unquoteScalar } from './parser/yaml-ast.js';
export { compileWorkflowIR } from './parser/workflow-ir.js';
export {
  buildTaintGraph,
  extractExpressions,
  matchDirectUntrustedSource,
  normalizeExpressionSyntax,
  resolveExpressionTaint,
} from './expression/taint-engine.js';
export { evaluateSecurityRules } from './rules/rule-engine.js';
export { autoHardenWorkflow, createUnifiedDiff } from './fixer/auto-hardener.js';
export { analyzeWorkflowDag } from './graph/dag-analyzer.js';
export { toSarifReport } from './reporters/sarif.js';
export { toMarkdownReport } from './reporters/markdown.js';

export function analyzeWorkflow(
  source: string,
  filePath = '.github/workflows/ci.yml',
): WorkflowAnalysisResult {
  const doc = compileWorkflowIR(source, filePath);
  const evalRes = evaluateSecurityRules(doc);
  return {
    filePath,
    workflowName: doc.name ?? filePath,
    score: evalRes.score,
    grade: evalRes.grade,
    breakdown: evalRes.breakdown,
    summary: evalRes.summary,
    findings: evalRes.findings,
    taintGraph: evalRes.taintGraph,
    document: doc,
  };
}
