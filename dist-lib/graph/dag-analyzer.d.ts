import type { SecurityFinding, WorkflowDocument, WorkflowDagReport } from '../types.js';
export declare function analyzeWorkflowDag(doc: WorkflowDocument, findings?: SecurityFinding[], taintedJobOutputs?: Record<string, string[]>): WorkflowDagReport;
//# sourceMappingURL=dag-analyzer.d.ts.map