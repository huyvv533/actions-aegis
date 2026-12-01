import type { ExpressionOccurrence, TaintGraph, TaintSourceMatch, WorkflowDocument } from '../types.js';
/**
 * Normalize bracket access like github.event.pull_request['title'] -> github.event.pull_request.title
 */
export declare function normalizeExpressionSyntax(exprInner: string): string;
export declare function extractExpressions(text: string, baseLine?: number): ExpressionOccurrence[];
export declare function matchDirectUntrustedSource(exprInner: string): TaintSourceMatch | null;
export declare function resolveExpressionTaint(exprInner: string, jobId: string, graph: TaintGraph): TaintSourceMatch | null;
export declare function buildTaintGraph(doc: WorkflowDocument): TaintGraph;
//# sourceMappingURL=taint-engine.d.ts.map