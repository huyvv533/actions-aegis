import type { WorkflowAnalysisResult } from '../types.js';

export function toMarkdownReport(results: WorkflowAnalysisResult | WorkflowAnalysisResult[]): string {
  const list = Array.isArray(results) ? results : [results];
  const totalFindings = list.reduce((sum, r) => sum + r.summary.total, 0);
  const avgScore =
    list.length === 0 ? 100 : Math.round(list.reduce((sum, r) => sum + r.score, 0) / list.length);

  const lines: string[] = [
    '# Actions Aegis — CI/CD Supply-Chain Security Report',
    '',
    `- **Workflows Audited:** ${list.length}`,
    `- **Average Security Score:** **${avgScore}/100**`,
    `- **Total Findings:** ${totalFindings}`,
    '',
  ];

  for (const r of list) {
    lines.push(`## \`${r.filePath}\` — **${r.score}/100 (${r.grade})**`);
    lines.push('');
    if (r.findings.length === 0) {
      lines.push('> No security vulnerabilities or supply-chain misconfigurations detected.');
      lines.push('');
      continue;
    }

    lines.push('| Line | Rule | Severity | CWE | Finding | Auto-Fix |');
    lines.push('| ---: | :--- | :--- | :--- | :--- | :---: |');
    for (const f of r.findings) {
      const safeTitle = f.title.replace(/\|/g, '\\|');
      lines.push(
        `| ${f.line} | \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${f.cwe} | ${safeTitle} | ${f.autoFixable ? 'Yes' : 'Manual'} |`,
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}
