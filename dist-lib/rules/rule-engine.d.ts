import type { AnalysisSummary, ScoreBreakdown, SecurityFinding, SecurityGrade, WorkflowDocument } from '../types.js';
export declare function evaluateSecurityRules(doc: WorkflowDocument): {
    findings: SecurityFinding[];
    score: number;
    grade: SecurityGrade;
    breakdown: ScoreBreakdown;
    summary: AnalysisSummary;
    taintGraph: {
        taintedStepOutputs: Record<string, string[]>;
        taintedJobOutputs: Record<string, string[]>;
    };
};
//# sourceMappingURL=rule-engine.d.ts.map