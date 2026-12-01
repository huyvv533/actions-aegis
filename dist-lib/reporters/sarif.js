function mapSeverityToSarifLevel(sev) {
    if (sev === 'critical' || sev === 'high')
        return 'error';
    if (sev === 'medium')
        return 'warning';
    return 'note';
}
function mapSeverityToSecurityScore(sev) {
    switch (sev) {
        case 'critical':
            return '9.5';
        case 'high':
            return '8.0';
        case 'medium':
            return '5.5';
        case 'low':
            return '2.5';
    }
}
export function toSarifReport(results, toolVersion = '1.0.0') {
    const list = Array.isArray(results) ? results : [results];
    const allFindings = list.flatMap((r) => r.findings);
    const ruleMap = new Map();
    for (const f of allFindings) {
        if (!ruleMap.has(f.ruleId)) {
            ruleMap.set(f.ruleId, {
                id: f.ruleId,
                name: f.ruleId,
                shortDescription: { text: f.title },
                fullDescription: { text: f.message },
                help: { text: f.remediation },
                properties: {
                    tags: ['security', 'github-actions', f.cwe, f.owaspCicd],
                    'security-severity': mapSeverityToSecurityScore(f.severity),
                },
            });
        }
    }
    return {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [
            {
                tool: {
                    driver: {
                        name: 'Actions Aegis',
                        version: toolVersion,
                        informationUri: 'https://github.com/huyvv533/actions-aegis',
                        rules: [...ruleMap.values()],
                    },
                },
                results: allFindings.map((f) => ({
                    ruleId: f.ruleId,
                    level: mapSeverityToSarifLevel(f.severity),
                    message: {
                        text: f.taintPath?.length
                            ? `${f.message} [Taint Path: ${f.taintPath.join(' -> ')}]`
                            : f.message,
                    },
                    locations: [
                        {
                            physicalLocation: {
                                artifactLocation: { uri: f.filePath },
                                region: {
                                    startLine: Math.max(1, f.line),
                                    endLine: Math.max(1, f.endLine),
                                    startColumn: Math.max(1, f.column),
                                },
                            },
                        },
                    ],
                    properties: {
                        cwe: f.cwe,
                        owaspCicd: f.owaspCicd,
                        autoFixable: f.autoFixable,
                    },
                })),
            },
        ],
    };
}
