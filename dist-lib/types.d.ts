export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type SecurityGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
export interface SourceSpan {
    startLine: number;
    startCol: number;
    endLine: number;
    endCol: number;
}
export type YamlValue = string | number | boolean | null | YamlValue[] | {
    [key: string]: YamlValue;
};
export interface YamlNode {
    kind: 'scalar' | 'map' | 'seq';
    value: YamlValue;
    raw?: string;
    span: SourceSpan;
    children?: Map<string, YamlNode>;
    items?: YamlNode[];
}
export interface WorkflowTrigger {
    name: string;
    line: number;
    config?: YamlNode;
}
export interface WorkflowStepIR {
    index: number;
    id?: string;
    name?: string;
    uses?: string;
    usesLine?: number;
    run?: string;
    runLine?: number;
    runIndent?: number;
    ifExpr?: string;
    ifLine?: number;
    shell?: string;
    withArgs: Map<string, {
        value: string;
        line: number;
    }>;
    withLine?: number;
    envVars: Map<string, {
        value: string;
        line: number;
    }>;
    envLine?: number;
    span: SourceSpan;
    indent: number;
}
export interface WorkflowJobIR {
    id: string;
    name?: string;
    ifExpr?: string;
    line: number;
    indent: number;
    runsOn: string[];
    runsOnLine?: number;
    needs: string[];
    needsLine?: number;
    permissions: Map<string, string> | 'read-all' | 'write-all' | null;
    permissionsLine?: number;
    timeoutMinutes?: number;
    timeoutLine?: number;
    environment?: string;
    environmentLine?: number;
    hasMatrix: boolean;
    matrixFactor: number;
    outputs: Map<string, {
        value: string;
        line: number;
    }>;
    outputsLine?: number;
    containerImages?: Array<{
        label: string;
        image: string;
        line: number;
    }>;
    envVars: Map<string, {
        value: string;
        line: number;
    }>;
    steps: WorkflowStepIR[];
    span: SourceSpan;
}
export interface WorkflowDocument {
    filePath: string;
    rawText: string;
    rawLines: string[];
    name?: string;
    triggers: WorkflowTrigger[];
    topPermissions: Map<string, string> | 'read-all' | 'write-all' | null;
    topPermissionsLine?: number;
    hasConcurrency: boolean;
    concurrencyCancelInProgress?: boolean;
    concurrencyLine?: number;
    topEnv: Map<string, {
        value: string;
        line: number;
    }>;
    jobs: WorkflowJobIR[];
    parseWarnings: string[];
}
export interface ExpressionOccurrence {
    raw: string;
    inner: string;
    line: number;
    column: number;
}
export interface TaintSourceMatch {
    expression: string;
    matchedPath: string;
    category: 'issue_or_pr_text' | 'comment_or_review' | 'branch_or_commit' | 'workflow_run_metadata' | 'indirect_step_output' | 'indirect_job_output';
    taintPath: string[];
}
export interface TaintGraph {
    stepOutputsTainted: Map<string, TaintSourceMatch>;
    jobOutputsTainted: Map<string, TaintSourceMatch>;
}
export interface SecurityFinding {
    ruleId: string;
    severity: Severity;
    cwe: string;
    owaspCicd: string;
    title: string;
    message: string;
    remediation: string;
    filePath: string;
    line: number;
    endLine: number;
    column: number;
    jobId?: string;
    stepIndex?: number;
    taintPath?: string[];
    autoFixable: boolean;
}
export interface ScoreBreakdown {
    supplyChain: number;
    injectionSafety: number;
    leastPrivilege: number;
    operationalResilience: number;
}
export interface AnalysisSummary {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
}
export interface WorkflowAnalysisResult {
    filePath: string;
    workflowName: string;
    score: number;
    grade: SecurityGrade;
    breakdown: ScoreBreakdown;
    summary: AnalysisSummary;
    findings: SecurityFinding[];
    taintGraph: {
        taintedStepOutputs: Record<string, string[]>;
        taintedJobOutputs: Record<string, string[]>;
    };
    document: WorkflowDocument;
}
export interface AppliedFix {
    ruleId: string;
    line: number;
    description: string;
}
export interface AutoHardenResult {
    filePath: string;
    originalYaml: string;
    hardenedYaml: string;
    diff: string;
    appliedFixes: AppliedFix[];
    beforeAnalysis: WorkflowAnalysisResult;
    afterAnalysis: WorkflowAnalysisResult;
}
export interface DagNodeView {
    id: string;
    label: string;
    stage: number;
    runner: string;
    matrixFactor: number;
    estimatedMinutes: number;
    estimatedCostUsd: number;
    tainted: boolean;
    findingCount: number;
    maxSeverity: Severity | 'clean';
    x: number;
    y: number;
}
export interface DagEdgeView {
    from: string;
    to: string;
    tainted: boolean;
    label?: string;
}
export interface WorkflowDagReport {
    hasCycle: boolean;
    cyclePath: string[];
    danglingNeeds: Array<{
        jobId: string;
        missingDep: string;
    }>;
    stages: string[][];
    totalEstimatedMinutes: number;
    totalEstimatedCostUsd: number;
    monthlyEstimate300RunsUsd: number;
    mermaidDiagram: string;
    nodes: DagNodeView[];
    edges: DagEdgeView[];
}
//# sourceMappingURL=types.d.ts.map