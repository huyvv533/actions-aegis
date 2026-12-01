const UNTRUSTED_PATTERNS = [
    { regex: /\bgithub\.event\.issue\.title\b/i, label: 'github.event.issue.title', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.issue\.body\b/i, label: 'github.event.issue.body', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.pull_request\.title\b/i, label: 'github.event.pull_request.title', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.pull_request\.body\b/i, label: 'github.event.pull_request.body', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.pull_request\.head\.ref\b/i, label: 'github.event.pull_request.head.ref', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.pull_request\.head\.label\b/i, label: 'github.event.pull_request.head.label', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.pull_request\.head\.repo\.default_branch\b/i, label: 'github.event.pull_request.head.repo.default_branch', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.pull_request\.user\.login\b/i, label: 'github.event.pull_request.user.login', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.comment\.body\b/i, label: 'github.event.comment.body', category: 'comment_or_review' },
    { regex: /\bgithub\.event\.review\.body\b/i, label: 'github.event.review.body', category: 'comment_or_review' },
    { regex: /\bgithub\.event\.review_comment\.body\b/i, label: 'github.event.review_comment.body', category: 'comment_or_review' },
    { regex: /\bgithub\.event\.discussion\.title\b/i, label: 'github.event.discussion.title', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.discussion\.body\b/i, label: 'github.event.discussion.body', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.pages(?:\[[^\]]+\]|\.[^.\s]+)*\.page_name\b/i, label: 'github.event.pages.*.page_name', category: 'issue_or_pr_text' },
    { regex: /\bgithub\.event\.commits(?:\[[^\]]+\]|\.[^.\s]+)*\.message\b/i, label: 'github.event.commits.*.message', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.commits(?:\[[^\]]+\]|\.[^.\s]+)*\.author\.(?:name|email)\b/i, label: 'github.event.commits.*.author', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.head_commit\.message\b/i, label: 'github.event.head_commit.message', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.head_commit\.author\.(?:name|email)\b/i, label: 'github.event.head_commit.author', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.workflow_run\.head_branch\b/i, label: 'github.event.workflow_run.head_branch', category: 'workflow_run_metadata' },
    { regex: /\bgithub\.event\.workflow_run\.display_title\b/i, label: 'github.event.workflow_run.display_title', category: 'workflow_run_metadata' },
    { regex: /\bgithub\.event\.workflow_run\.head_commit\.message\b/i, label: 'github.event.workflow_run.head_commit.message', category: 'workflow_run_metadata' },
    { regex: /\bgithub\.head_ref\b/i, label: 'github.head_ref', category: 'branch_or_commit' },
    { regex: /\bgithub\.event\.inputs\.[a-zA-Z0-9_-]+\b/i, label: 'github.event.inputs.*', category: 'issue_or_pr_text' },
];
/**
 * Normalize bracket access like github.event.pull_request['title'] -> github.event.pull_request.title
 */
export function normalizeExpressionSyntax(exprInner) {
    return exprInner
        .replace(/\[['"]([a-zA-Z0-9_-]+)['"]\]/g, '.$1')
        .replace(/\s+/g, ' ')
        .trim();
}
export function extractExpressions(text, baseLine = 1) {
    const results = [];
    if (!text.includes('${{'))
        return results;
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
        const lineText = lines[i];
        const re = /\$\{\{([\s\S]*?)\}\}/g;
        let m;
        while ((m = re.exec(lineText)) !== null) {
            results.push({
                raw: m[0],
                inner: m[1].trim(),
                line: baseLine + i,
                column: m.index + 1,
            });
        }
    }
    return results;
}
export function matchDirectUntrustedSource(exprInner) {
    const norm = normalizeExpressionSyntax(exprInner);
    for (const pat of UNTRUSTED_PATTERNS) {
        const m = pat.regex.exec(norm);
        if (m) {
            return {
                expression: exprInner.trim(),
                matchedPath: m[0],
                category: pat.category,
                taintPath: [m[0]],
            };
        }
    }
    return null;
}
function findWrittenOutputKeys(runScript) {
    const keys = new Set();
    const re = /([a-zA-Z_][a-zA-Z0-9_-]*)=[^\n]*?>>\s*["']?\$[{]?GITHUB_OUTPUT[}]?["']?/g;
    let m;
    while ((m = re.exec(runScript)) !== null) {
        keys.add(m[1]);
    }
    // Also catch `echo "key=..." >> $GITHUB_OUTPUT` or `printf ... >> "$GITHUB_OUTPUT"`
    const reEcho = /(?:echo|printf)\s+["']([a-zA-Z_][a-zA-Z0-9_-]*)=[^"'\n]*["'][^\n]*?>>\s*["']?\$[{]?GITHUB_OUTPUT[}]?["']?/g;
    while ((m = reEcho.exec(runScript)) !== null) {
        keys.add(m[1]);
    }
    return [...keys];
}
export function resolveExpressionTaint(exprInner, jobId, graph) {
    const direct = matchDirectUntrustedSource(exprInner);
    if (direct)
        return direct;
    const norm = normalizeExpressionSyntax(exprInner);
    // Check indirect step outputs within same job: steps.<stepId>.outputs.<outKey>
    const stepRefRe = /\bsteps\.([a-zA-Z0-9_-]+)\.outputs\.([a-zA-Z0-9_-]+)\b/g;
    let sm;
    while ((sm = stepRefRe.exec(norm)) !== null) {
        const key = `${jobId}::${sm[1]}::${sm[2]}`;
        const prev = graph.stepOutputsTainted.get(key);
        if (prev) {
            return {
                expression: exprInner.trim(),
                matchedPath: prev.matchedPath,
                category: 'indirect_step_output',
                taintPath: [...prev.taintPath, `steps.${sm[1]}.outputs.${sm[2]}`],
            };
        }
    }
    // Check indirect job outputs: needs.<upstreamJob>.outputs.<outKey>
    const jobRefRe = /\bneeds\.([a-zA-Z0-9_-]+)\.outputs\.([a-zA-Z0-9_-]+)\b/g;
    let jm;
    while ((jm = jobRefRe.exec(norm)) !== null) {
        const key = `${jm[1]}::${jm[2]}`;
        const prev = graph.jobOutputsTainted.get(key);
        if (prev) {
            return {
                expression: exprInner.trim(),
                matchedPath: prev.matchedPath,
                category: 'indirect_job_output',
                taintPath: [...prev.taintPath, `needs.${jm[1]}.outputs.${jm[2]}`],
            };
        }
    }
    return null;
}
function findJobTaintInStep(job, graph) {
    for (const step of job.steps) {
        let stepTaint = null;
        // 1) Taint from step `env:` values
        for (const [envName, envMeta] of step.envVars.entries()) {
            for (const occ of extractExpressions(envMeta.value, envMeta.line)) {
                const hit = resolveExpressionTaint(occ.inner, job.id, graph);
                if (hit) {
                    stepTaint = {
                        ...hit,
                        taintPath: [...hit.taintPath, `step[${step.id ?? step.index}].env.${envName}`],
                    };
                    break;
                }
            }
            if (stepTaint)
                break;
        }
        // 2) Taint from step `with:` arguments (e.g. actions/github-script)
        if (!stepTaint) {
            for (const [withKey, withMeta] of step.withArgs.entries()) {
                for (const occ of extractExpressions(withMeta.value, withMeta.line)) {
                    const hit = resolveExpressionTaint(occ.inner, job.id, graph);
                    if (hit) {
                        stepTaint = {
                            ...hit,
                            taintPath: [...hit.taintPath, `step[${step.id ?? step.index}].with.${withKey}`],
                        };
                        break;
                    }
                }
                if (stepTaint)
                    break;
            }
        }
        // 3) Taint directly in `run:`
        if (!stepTaint && step.run) {
            for (const occ of extractExpressions(step.run, step.runLine ?? step.span.startLine)) {
                const hit = resolveExpressionTaint(occ.inner, job.id, graph);
                if (hit) {
                    stepTaint = hit;
                    break;
                }
            }
        }
        // Propagate to step outputs written via $GITHUB_OUTPUT
        if (stepTaint && step.id && step.run) {
            const writtenKeys = findWrittenOutputKeys(step.run);
            for (const outKey of writtenKeys) {
                graph.stepOutputsTainted.set(`${job.id}::${step.id}::${outKey}`, {
                    ...stepTaint,
                    taintPath: [...stepTaint.taintPath, `${job.id}.${step.id} -> GITHUB_OUTPUT.${outKey}`],
                });
            }
        }
        else if (step.id && step.uses?.includes('actions/github-script') && step.withArgs.has('script')) {
            const script = step.withArgs.get('script').value;
            if (script.includes('setOutput') && stepTaint) {
                const outMatches = [...script.matchAll(/setOutput\(\s*['"]([a-zA-Z0-9_-]+)['"]/g)];
                for (const m of outMatches) {
                    graph.stepOutputsTainted.set(`${job.id}::${step.id}::${m[1]}`, {
                        ...stepTaint,
                        taintPath: [...stepTaint.taintPath, `${job.id}.${step.id} -> setOutput.${m[1]}`],
                    });
                }
            }
        }
    }
    // Record job outputs referencing tainted step/need outputs
    for (const [outKey, outMeta] of job.outputs.entries()) {
        for (const occ of extractExpressions(outMeta.value, outMeta.line)) {
            const hit = resolveExpressionTaint(occ.inner, job.id, graph);
            if (hit) {
                graph.jobOutputsTainted.set(`${job.id}::${outKey}`, {
                    ...hit,
                    taintPath: [...hit.taintPath, `job.${job.id}.outputs.${outKey}`],
                });
                break;
            }
        }
    }
}
export function buildTaintGraph(doc) {
    const graph = {
        stepOutputsTainted: new Map(),
        jobOutputsTainted: new Map(),
    };
    // Multi-pass fixed-point propagation over jobs so forward references work too
    const maxPasses = Math.max(1, doc.jobs.length);
    for (let pass = 0; pass < maxPasses; pass++) {
        const beforeSize = graph.stepOutputsTainted.size + graph.jobOutputsTainted.size;
        for (const job of doc.jobs) {
            findJobTaintInStep(job, graph);
        }
        const afterSize = graph.stepOutputsTainted.size + graph.jobOutputsTainted.size;
        if (afterSize === beforeSize && pass > 0)
            break;
    }
    return graph;
}
