function runnerRateUsdPerMinute(runsOn) {
    const joined = runsOn.join(', ').toLowerCase();
    if (!joined)
        return { label: 'ubuntu-latest', rate: 0.008 };
    if (joined.includes('macos'))
        return { label: runsOn[0], rate: 0.08 };
    if (joined.includes('windows'))
        return { label: runsOn[0], rate: 0.016 };
    if (joined.includes('self-hosted'))
        return { label: 'self-hosted', rate: 0.0 };
    return { label: runsOn[0], rate: 0.008 };
}
function estimateJobMinutes(job) {
    let mins = 1.0;
    for (const step of job.steps) {
        if (step.uses?.includes('actions/checkout'))
            mins += 0.25;
        else if (step.uses?.includes('setup-'))
            mins += 0.35;
        else if (step.run) {
            const cmd = step.run.toLowerCase();
            if (cmd.includes('build') || cmd.includes('docker') || cmd.includes('cargo') || cmd.includes('gradle')) {
                mins += 2.2;
            }
            else if (cmd.includes('test') || cmd.includes('vitest') || cmd.includes('pytest') || cmd.includes('jest')) {
                mins += 1.4;
            }
            else {
                mins += 0.5;
            }
        }
        else {
            mins += 0.3;
        }
    }
    return Math.round(mins * 10) / 10;
}
export function analyzeWorkflowDag(doc, findings = [], taintedJobOutputs = {}) {
    const jobs = doc.jobs;
    const byId = new Map(jobs.map((j) => [j.id, j]));
    const danglingNeeds = [];
    for (const job of jobs) {
        for (const dep of job.needs) {
            if (!byId.has(dep)) {
                danglingNeeds.push({ jobId: job.id, missingDep: dep });
            }
        }
    }
    // Kahn topological layering
    const inDegree = new Map();
    const dependents = new Map();
    for (const job of jobs) {
        const validDeps = job.needs.filter((d) => byId.has(d));
        inDegree.set(job.id, validDeps.length);
        for (const dep of validDeps) {
            const list = dependents.get(dep) ?? [];
            list.push(job.id);
            dependents.set(dep, list);
        }
    }
    const stages = [];
    const stageOf = new Map();
    let frontier = jobs.filter((j) => (inDegree.get(j.id) ?? 0) === 0).map((j) => j.id);
    let processed = 0;
    while (frontier.length > 0) {
        const stageIdx = stages.length;
        stages.push([...frontier]);
        const nextFrontier = [];
        for (const id of frontier) {
            stageOf.set(id, stageIdx);
            processed++;
            for (const child of dependents.get(id) ?? []) {
                const nextDeg = (inDegree.get(child) ?? 1) - 1;
                inDegree.set(child, nextDeg);
                if (nextDeg === 0)
                    nextFrontier.push(child);
            }
        }
        frontier = nextFrontier;
    }
    const hasCycle = processed < jobs.length;
    const cyclePath = hasCycle
        ? jobs.filter((j) => !stageOf.has(j.id)).map((j) => j.id)
        : [];
    if (hasCycle) {
        stages.push(cyclePath);
        for (const cid of cyclePath) {
            stageOf.set(cid, stages.length - 1);
        }
    }
    const taintedJobsSet = new Set();
    for (const k of Object.keys(taintedJobOutputs)) {
        const [jId] = k.split('::');
        if (jId)
            taintedJobsSet.add(jId);
    }
    for (const f of findings) {
        if (f.ruleId === 'AEGIS-002' && f.jobId)
            taintedJobsSet.add(f.jobId);
    }
    const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
    const nodes = [];
    let totalMinutes = 0;
    let totalCostUsd = 0;
    const colSpacing = 240;
    const rowSpacing = 104;
    stages.forEach((stageIds, stageIdx) => {
        stageIds.forEach((jobId, rowIdx) => {
            const job = byId.get(jobId);
            const runnerInfo = runnerRateUsdPerMinute(job.runsOn);
            const mins = estimateJobMinutes(job);
            const jobTotalMins = mins * job.matrixFactor;
            const jobCost = jobTotalMins * runnerInfo.rate;
            totalMinutes += jobTotalMins;
            totalCostUsd += jobCost;
            const jobFindings = findings.filter((f) => f.jobId === jobId);
            let maxSeverity = 'clean';
            let maxScore = 0;
            for (const jf of jobFindings) {
                if (sevRank[jf.severity] > maxScore) {
                    maxScore = sevRank[jf.severity];
                    maxSeverity = jf.severity;
                }
            }
            nodes.push({
                id: job.id,
                label: job.name ?? job.id,
                stage: stageIdx,
                runner: runnerInfo.label,
                matrixFactor: job.matrixFactor,
                estimatedMinutes: Math.round(jobTotalMins * 10) / 10,
                estimatedCostUsd: Math.round(jobCost * 1000) / 1000,
                tainted: taintedJobsSet.has(job.id),
                findingCount: jobFindings.length,
                maxSeverity,
                x: 40 + stageIdx * colSpacing,
                y: 36 + rowIdx * rowSpacing,
            });
        });
    });
    const edges = [];
    for (const job of jobs) {
        for (const dep of job.needs) {
            if (!byId.has(dep))
                continue;
            const taintedEdge = taintedJobsSet.has(dep) && taintedJobsSet.has(job.id);
            edges.push({
                from: dep,
                to: job.id,
                tainted: taintedEdge,
                label: taintedEdge ? 'TAINTED OUTPUT' : undefined,
            });
        }
    }
    const mermaidLines = ['flowchart LR'];
    for (const n of nodes) {
        const safeLabel = n.label.replace(/"/g, "'");
        const matrixTag = n.matrixFactor > 1 ? ` x${n.matrixFactor}` : '';
        mermaidLines.push(`  ${n.id}["${safeLabel} (${n.runner}${matrixTag})"]`);
    }
    for (const e of edges) {
        if (e.tainted) {
            mermaidLines.push(`  ${e.from} -. "tainted output" .-> ${e.to}`);
        }
        else {
            mermaidLines.push(`  ${e.from} --> ${e.to}`);
        }
    }
    const roundedTotalCost = Math.round(totalCostUsd * 1000) / 1000;
    return {
        hasCycle,
        cyclePath,
        danglingNeeds,
        stages,
        totalEstimatedMinutes: Math.round(totalMinutes * 10) / 10,
        totalEstimatedCostUsd: roundedTotalCost,
        monthlyEstimate300RunsUsd: Math.round(roundedTotalCost * 300 * 100) / 100,
        mermaidDiagram: mermaidLines.join('\n'),
        nodes,
        edges,
    };
}
