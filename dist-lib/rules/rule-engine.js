import { resolvePinnedSha } from '../data/pinned-actions.js';
import { buildTaintGraph, extractExpressions, matchDirectUntrustedSource, resolveExpressionTaint, } from '../expression/taint-engine.js';
const WRITE_PERMS = new Set(['write', 'admin']);
const PRIVILEGED_WRITE_SCOPES = new Set(['contents', 'id-token', 'packages', 'pages', 'actions', 'security-events', 'deployments']);
const PUBLIC_UNTRUSTED_TRIGGERS = new Set([
    'pull_request',
    'pull_request_target',
    'issues',
    'issue_comment',
    'pull_request_review',
    'pull_request_review_comment',
    'discussion',
    'discussion_comment',
]);
function hasTrigger(doc, names) {
    return doc.triggers.some((t) => names.includes(t.name));
}
function isDangerousRefCheckout(refVal) {
    const lower = refVal.toLowerCase();
    return (lower.includes('github.event.pull_request.head.sha') ||
        lower.includes('github.event.pull_request.head.ref') ||
        lower.includes('github.event.pull_request.merge_commit_sha') ||
        lower.includes('github.event.workflow_run.head_sha') ||
        lower.includes('github.event.workflow_run.head_branch') ||
        lower.includes('github.head_ref') ||
        /refs\/pull\/\$\{\{.*?\}\}\/merge/i.test(lower));
}
function detectCyclesAndDangling(jobs) {
    const byId = new Set(jobs.map((j) => j.id));
    const dangling = [];
    for (const job of jobs) {
        for (const dep of job.needs) {
            if (!byId.has(dep)) {
                dangling.push({ jobId: job.id, dep, line: job.needsLine ?? job.line });
            }
        }
    }
    const color = new Map();
    const cycleJobs = new Set();
    const adj = new Map();
    for (const job of jobs) {
        adj.set(job.id, job.needs.filter((d) => byId.has(d)));
    }
    function dfs(u) {
        color.set(u, 1);
        for (const v of adj.get(u) ?? []) {
            const c = color.get(v) ?? 0;
            if (c === 1) {
                cycleJobs.add(u);
                cycleJobs.add(v);
                return true;
            }
            if (c === 0 && dfs(v)) {
                cycleJobs.add(u);
            }
        }
        color.set(u, 2);
        return false;
    }
    for (const job of jobs) {
        if ((color.get(job.id) ?? 0) === 0)
            dfs(job.id);
    }
    return { dangling, cycleJobs };
}
function computeScores(findings) {
    const penaltyByWeight = {
        critical: 24,
        high: 14,
        medium: 7,
        low: 3,
    };
    let sc = 100;
    let inj = 100;
    let priv = 100;
    let ops = 100;
    let totalPenalty = 0;
    for (const f of findings) {
        const p = penaltyByWeight[f.severity];
        totalPenalty += p;
        if (f.ruleId === 'AEGIS-003' || f.ruleId === 'AEGIS-005' || f.ruleId === 'AEGIS-008' || f.ruleId === 'AEGIS-015') {
            sc = Math.max(0, sc - p * 1.4);
        }
        else if (f.ruleId === 'AEGIS-001' || f.ruleId === 'AEGIS-002' || f.ruleId === 'AEGIS-006' || f.ruleId === 'AEGIS-016') {
            inj = Math.max(0, inj - p * 1.3);
        }
        else if (f.ruleId === 'AEGIS-004' ||
            f.ruleId === 'AEGIS-007' ||
            f.ruleId === 'AEGIS-009' ||
            f.ruleId === 'AEGIS-012' ||
            f.ruleId === 'AEGIS-014') {
            priv = Math.max(0, priv - p * 1.4);
        }
        else {
            ops = Math.max(0, ops - p * 2.2);
        }
    }
    const score = Math.max(0, Math.min(100, Math.round(100 - totalPenalty)));
    let grade = 'F';
    if (score >= 97)
        grade = 'A+';
    else if (score >= 90)
        grade = 'A';
    else if (score >= 80)
        grade = 'B';
    else if (score >= 65)
        grade = 'C';
    else if (score >= 45)
        grade = 'D';
    return {
        score,
        grade,
        breakdown: {
            supplyChain: Math.round(sc),
            injectionSafety: Math.round(inj),
            leastPrivilege: Math.round(priv),
            operationalResilience: Math.round(ops),
        },
    };
}
export function evaluateSecurityRules(doc) {
    const findings = [];
    const taintGraph = buildTaintGraph(doc);
    const isPrTarget = hasTrigger(doc, ['pull_request_target']);
    const isWorkflowRun = hasTrigger(doc, ['workflow_run']);
    const hasPublicUntrustedTrigger = doc.triggers.some((t) => PUBLIC_UNTRUSTED_TRIGGERS.has(t.name));
    const hasBranchOrPrTrigger = doc.triggers.some((t) => t.name === 'pull_request' || t.name === 'push');
    // AEGIS-004: Top-level permissions checks
    if (doc.topPermissions === null) {
        const line = doc.jobs[0]?.line ?? doc.triggers[0]?.line ?? 1;
        findings.push({
            ruleId: 'AEGIS-004',
            severity: 'high',
            cwe: 'CWE-250',
            owaspCicd: 'CICD-SEC-02',
            title: 'Missing explicit workflow permissions block',
            message: 'Workflow does not declare top-level `permissions:`. On repositories using legacy defaults, GITHUB_TOKEN inherits broad read-write access across all scopes.',
            remediation: 'Add explicit least-privilege `permissions:\\n  contents: read` at workflow root and elevate individual jobs only where needed.',
            filePath: doc.filePath,
            line,
            endLine: line,
            column: 1,
            autoFixable: true,
        });
    }
    else if (doc.topPermissions === 'write-all') {
        const line = doc.topPermissionsLine ?? 1;
        findings.push({
            ruleId: 'AEGIS-004',
            severity: 'critical',
            cwe: 'CWE-250',
            owaspCicd: 'CICD-SEC-02',
            title: 'Unrestricted `permissions: write-all` granted at workflow root',
            message: 'Every job and third-party action in this workflow receives write permissions to code, packages, checks, PRs, and deployments.',
            remediation: 'Replace `permissions: write-all` with `permissions:\\n  contents: read` and scope write permissions strictly to specific deployment jobs.',
            filePath: doc.filePath,
            line,
            endLine: line,
            column: 1,
            autoFixable: false,
        });
    }
    else if (doc.topPermissions instanceof Map) {
        const broadWrites = [...doc.topPermissions.entries()]
            .filter(([scope, level]) => PRIVILEGED_WRITE_SCOPES.has(scope) && WRITE_PERMS.has(level.toLowerCase()))
            .map(([scope]) => scope);
        if (broadWrites.length > 0 && doc.jobs.length > 1) {
            const line = doc.topPermissionsLine ?? 1;
            findings.push({
                ruleId: 'AEGIS-004',
                severity: 'medium',
                cwe: 'CWE-250',
                owaspCicd: 'CICD-SEC-02',
                title: `Broad top-level write permission(s): ${broadWrites.join(', ')}`,
                message: `Workflow grants top-level write access (${broadWrites.join(', ')}) shared across all ${doc.jobs.length} jobs instead of scoping write privileges to the exact job that requires them.`,
                remediation: 'Set top-level `permissions: contents: read` and move write scopes to the specific job block.',
                filePath: doc.filePath,
                line,
                endLine: line,
                column: 1,
                autoFixable: false,
            });
        }
    }
    // AEGIS-014 (top-level id-token: write on pull_request)
    if (hasTrigger(doc, ['pull_request', 'pull_request_target']) &&
        doc.topPermissions instanceof Map &&
        doc.topPermissions.get('id-token')?.toLowerCase() === 'write') {
        const line = doc.topPermissionsLine ?? 1;
        findings.push({
            ruleId: 'AEGIS-014',
            severity: 'high',
            cwe: 'CWE-284',
            owaspCicd: 'CICD-SEC-06',
            title: 'OIDC `id-token: write` enabled on pull request trigger',
            message: 'Minting cloud OIDC identity tokens on pull request workflows exposes cloud roles to untrusted contributor code.',
            remediation: 'Remove `id-token: write` from pull request workflows or restrict OIDC jobs to protected `main` pushes with a deployment `environment:`.',
            filePath: doc.filePath,
            line,
            endLine: line,
            column: 1,
            autoFixable: false,
        });
    }
    // AEGIS-011: Missing concurrency cancellation on push/pull_request
    if (hasBranchOrPrTrigger && (!doc.hasConcurrency || doc.concurrencyCancelInProgress === false)) {
        const line = doc.concurrencyLine ?? doc.triggers[0]?.line ?? 1;
        findings.push({
            ruleId: 'AEGIS-011',
            severity: 'low',
            cwe: 'CWE-400',
            owaspCicd: 'CICD-SEC-10',
            title: 'Missing `concurrency` cancel-in-progress guard',
            message: 'Rapid force-pushes queue redundant parallel runner minutes instead of cancelling superseded runs.',
            remediation: 'Add `concurrency: { group: "${{ github.workflow }}-${{ github.ref }}", cancel-in-progress: true }` at workflow root.',
            filePath: doc.filePath,
            line,
            endLine: line,
            column: 1,
            autoFixable: false,
        });
    }
    // AEGIS-013: DAG cycles & undefined job needs
    const { dangling, cycleJobs } = detectCyclesAndDangling(doc.jobs);
    for (const d of dangling) {
        findings.push({
            ruleId: 'AEGIS-013',
            severity: 'high',
            cwe: 'CWE-841',
            owaspCicd: 'CICD-SEC-01',
            title: `Job \`${d.jobId}\` references undefined dependency \`needs: ${d.dep}\``,
            message: `Job \`${d.jobId}\` depends on \`${d.dep}\`, which does not exist in this workflow, causing silent validation failure on GitHub.`,
            remediation: `Fix \`needs:\` in job \`${d.jobId}\` to reference an existing job ID.`,
            filePath: doc.filePath,
            line: d.line,
            endLine: d.line,
            column: 1,
            jobId: d.jobId,
            autoFixable: false,
        });
    }
    for (const cj of cycleJobs) {
        const jobObj = doc.jobs.find((j) => j.id === cj);
        findings.push({
            ruleId: 'AEGIS-013',
            severity: 'high',
            cwe: 'CWE-841',
            owaspCicd: 'CICD-SEC-01',
            title: `Circular job dependency cycle involving \`${cj}\``,
            message: `Job \`${cj}\` participates in a \`needs:\` cycle; GitHub Actions rejects cyclic workflows.`,
            remediation: 'Break the cyclic `needs:` reference so jobs form a strict DAG.',
            filePath: doc.filePath,
            line: jobObj.needsLine ?? jobObj.line,
            endLine: jobObj.needsLine ?? jobObj.line,
            column: 1,
            jobId: cj,
            autoFixable: false,
        });
    }
    // Per-job and per-step rules
    for (const job of doc.jobs) {
        // AEGIS-010: Missing timeout-minutes
        if (job.timeoutMinutes === undefined) {
            findings.push({
                ruleId: 'AEGIS-010',
                severity: 'low',
                cwe: 'CWE-400',
                owaspCicd: 'CICD-SEC-10',
                title: `Job \`${job.id}\` lacks \`timeout-minutes\``,
                message: `Without \`timeout-minutes\`, a hung test or build stalls for the 360-minute (6-hour) GitHub default, burning runner quota.`,
                remediation: 'Set `timeout-minutes: 15` (or 30) on each job.',
                filePath: doc.filePath,
                line: job.line,
                endLine: job.line,
                column: job.indent + 1,
                jobId: job.id,
                autoFixable: true,
            });
        }
        // AEGIS-012: Self-hosted runner on untrusted public trigger
        if (hasPublicUntrustedTrigger &&
            job.runsOn.some((label) => label.toLowerCase().includes('self-hosted'))) {
            findings.push({
                ruleId: 'AEGIS-012',
                severity: 'critical',
                cwe: 'CWE-269',
                owaspCicd: 'CICD-SEC-01',
                title: `Self-hosted runner exposed to untrusted trigger in job \`${job.id}\``,
                message: 'Self-hosted runners persist state across runs and sit inside private networks; exposing them to public pull_request/issue triggers allows persistent RCE & lateral movement.',
                remediation: 'Use ephemeral GitHub-hosted runners (`ubuntu-latest`) for public PR/issue triggers.',
                filePath: doc.filePath,
                line: job.runsOnLine ?? job.line,
                endLine: job.runsOnLine ?? job.line,
                column: 1,
                jobId: job.id,
                autoFixable: false,
            });
        }
        // AEGIS-014: Job-level id-token: write check
        if (job.permissions instanceof Map &&
            job.permissions.get('id-token')?.toLowerCase() === 'write') {
            const gatedToMainPush = Boolean(job.ifExpr &&
                !job.ifExpr.includes('pull_request') &&
                (job.ifExpr.includes("github.event_name == 'push'") ||
                    job.ifExpr.includes("github.ref == 'refs/heads/main'")));
            if (hasTrigger(doc, ['pull_request', 'pull_request_target']) && !gatedToMainPush) {
                findings.push({
                    ruleId: 'AEGIS-014',
                    severity: 'high',
                    cwe: 'CWE-284',
                    owaspCicd: 'CICD-SEC-06',
                    title: `OIDC \`id-token: write\` inside pull-request job \`${job.id}\``,
                    message: 'Cloud OIDC tokens must never be minted during pull request runs.',
                    remediation: 'Remove `id-token: write` from PR-triggered jobs or guard the job with `if: github.event_name == \'push\' && github.ref == \'refs/heads/main\'` + a protected `environment:`.',
                    filePath: doc.filePath,
                    line: job.permissionsLine ?? job.line,
                    endLine: job.permissionsLine ?? job.line,
                    column: 1,
                    jobId: job.id,
                    autoFixable: false,
                });
            }
            else if (!job.environment) {
                findings.push({
                    ruleId: 'AEGIS-014',
                    severity: 'medium',
                    cwe: 'CWE-284',
                    owaspCicd: 'CICD-SEC-06',
                    title: `OIDC \`id-token: write\` in job \`${job.id}\` lacks \`environment:\` guard`,
                    message: 'Jobs minting cloud OIDC tokens without a protected deployment `environment:` cannot enforce branch rules or required reviewers.',
                    remediation: 'Bind this job to a protected GitHub deployment `environment:` (e.g. `environment: production`).',
                    filePath: doc.filePath,
                    line: job.permissionsLine ?? job.line,
                    endLine: job.permissionsLine ?? job.line,
                    column: 1,
                    jobId: job.id,
                    autoFixable: false,
                });
            }
        }
        // AEGIS-015: Unpinned job container or services Docker image without @sha256 digest
        for (const cImg of job.containerImages ?? []) {
            const cleanImg = cImg.image.trim().replace(/^['"]|['"]$/g, '');
            if (cleanImg && !/@sha256:[0-9a-f]{64}/i.test(cleanImg)) {
                findings.push({
                    ruleId: 'AEGIS-015',
                    severity: 'high',
                    cwe: 'CWE-829',
                    owaspCicd: 'CICD-SEC-08',
                    title: `Unpinned \`${cImg.label}\` container image \`${cleanImg}\` lacks \`@sha256:\` digest`,
                    message: `Job \`${job.id}\` runs \`${cImg.label}\` from mutable image tag \`${cleanImg}\` without an immutable SHA-256 digest, exposing runner secrets and workspace code to registry tag hijacking.`,
                    remediation: 'Pin container and service images to an immutable digest (`image: <repo>:<tag>@sha256:<64-hex-digest>`).',
                    filePath: doc.filePath,
                    line: cImg.line,
                    endLine: cImg.line,
                    column: 1,
                    jobId: job.id,
                    autoFixable: false,
                });
            }
        }
        let jobDownloadedArtifactInWorkflowRun = false;
        for (const step of job.steps) {
            // Uses-based checks
            if (step.uses) {
                const cleanUses = step.uses.trim().replace(/^['"]|['"]$/g, '');
                const line = step.usesLine ?? step.span.startLine;
                // AEGIS-001: pull_request_target / workflow_run checking out untrusted head
                if (cleanUses.startsWith('actions/checkout@')) {
                    const refArg = step.withArgs.get('ref');
                    if ((isPrTarget || isWorkflowRun) && refArg && isDangerousRefCheckout(refArg.value)) {
                        findings.push({
                            ruleId: 'AEGIS-001',
                            severity: 'critical',
                            cwe: 'CWE-94',
                            owaspCicd: 'CICD-SEC-01',
                            title: 'Privileged workflow checks out untrusted PR / fork head (Pwn Request)',
                            message: `Checking out \`${refArg.value}\` under \`${isPrTarget ? 'pull_request_target' : 'workflow_run'}\` runs attacker-controlled build scripts & tests with write token and repository secrets.`,
                            remediation: 'Use `pull_request` for untrusted code builds, or keep `actions/checkout` on the trusted base commit without checking out fork PR head refs.',
                            filePath: doc.filePath,
                            line: refArg.line,
                            endLine: refArg.line,
                            column: 1,
                            jobId: job.id,
                            stepIndex: step.index,
                            autoFixable: false,
                        });
                    }
                    // AEGIS-007: persist-credentials: false missing
                    const persistArg = step.withArgs.get('persist-credentials');
                    if (!persistArg || persistArg.value.toLowerCase() !== 'false') {
                        findings.push({
                            ruleId: 'AEGIS-007',
                            severity: 'medium',
                            cwe: 'CWE-522',
                            owaspCicd: 'CICD-SEC-06',
                            title: '`actions/checkout` persists GITHUB_TOKEN inside `.git/config`',
                            message: 'By default, `actions/checkout` writes the runner token to `.git/config`, allowing any compromised build dependency or post-checkout script to push commits or leak credentials.',
                            remediation: 'Add `persist-credentials: false` under `with:` on `actions/checkout`.',
                            filePath: doc.filePath,
                            line,
                            endLine: line,
                            column: 1,
                            jobId: job.id,
                            stepIndex: step.index,
                            autoFixable: true,
                        });
                    }
                }
                // Track artifact download on workflow_run (AEGIS-005)
                if (isWorkflowRun && cleanUses.startsWith('actions/download-artifact@')) {
                    jobDownloadedArtifactInWorkflowRun = true;
                }
                // AEGIS-016: Untrusted ${{ ... }} expression interpolated inside actions/github-script with.script
                if (cleanUses.startsWith('actions/github-script@')) {
                    const scriptArg = step.withArgs.get('script');
                    if (scriptArg) {
                        const scriptExprs = extractExpressions(scriptArg.value, scriptArg.line);
                        const seenScriptExprs = new Set();
                        for (const occ of scriptExprs) {
                            if (seenScriptExprs.has(occ.raw))
                                continue;
                            const taint = resolveExpressionTaint(occ.inner, job.id, taintGraph);
                            if (taint) {
                                seenScriptExprs.add(occ.raw);
                                findings.push({
                                    ruleId: 'AEGIS-016',
                                    severity: 'critical',
                                    cwe: 'CWE-94',
                                    owaspCicd: 'CICD-SEC-03',
                                    title: `Untrusted expression \`${occ.raw}\` injected into \`actions/github-script\` code`,
                                    message: `Interpolating \`${occ.raw}\` directly inside \`with.script\` allows attacker-controlled PR/issue text to break out of JavaScript literals and execute arbitrary Node.js code with the workflow's \`github\` API client.`,
                                    remediation: 'Pass untrusted expressions through step `env:` and read `process.env.UNTRUSTED_VAL` inside `script:`.',
                                    filePath: doc.filePath,
                                    line: occ.line,
                                    endLine: occ.line,
                                    column: occ.column,
                                    jobId: job.id,
                                    stepIndex: step.index,
                                    taintPath: taint.taintPath,
                                    autoFixable: false,
                                });
                            }
                        }
                    }
                }
                // AEGIS-003 & AEGIS-008: Unpinned action ref or unpinned docker:// image
                if (cleanUses.startsWith('docker://')) {
                    if (!/@sha256:[0-9a-f]{64}/i.test(cleanUses)) {
                        findings.push({
                            ruleId: 'AEGIS-008',
                            severity: 'high',
                            cwe: 'CWE-829',
                            owaspCicd: 'CICD-SEC-08',
                            title: `Mutable Docker image reference \`${cleanUses}\``,
                            message: 'Docker tag references without an immutable `@sha256:` digest can be silently overwritten upstream.',
                            remediation: 'Pin the container URI with `@sha256:<64-hex-digest>`.',
                            filePath: doc.filePath,
                            line,
                            endLine: line,
                            column: 1,
                            jobId: job.id,
                            stepIndex: step.index,
                            autoFixable: false,
                        });
                    }
                }
                else if (!cleanUses.startsWith('./') && !cleanUses.startsWith('../')) {
                    const atIdx = cleanUses.indexOf('@');
                    const ref = atIdx > 0 ? cleanUses.slice(atIdx + 1).trim() : '';
                    if (!/^[0-9a-f]{40}$/i.test(ref)) {
                        const pinned = resolvePinnedSha(cleanUses);
                        findings.push({
                            ruleId: 'AEGIS-003',
                            severity: 'high',
                            cwe: 'CWE-829',
                            owaspCicd: 'CICD-SEC-08',
                            title: `Action \`${cleanUses}\` pinned to mutable tag/branch instead of commit SHA`,
                            message: `Mutable refs (\`${ref || 'missing'}\`) can be force-pushed or hijacked (as seen in tj-actions/changed-files supply-chain compromises).`,
                            remediation: pinned
                                ? `Pin to verified 40-char SHA: \`uses: ${pinned.actionSlug}@${pinned.sha} # ${pinned.tagLabel}\`.`
                                : `Pin \`${cleanUses}\` to an immutable 40-character Git commit SHA.`,
                            filePath: doc.filePath,
                            line,
                            endLine: line,
                            column: 1,
                            jobId: job.id,
                            stepIndex: step.index,
                            autoFixable: Boolean(pinned),
                        });
                    }
                }
            }
            // Run-based checks
            if (step.run) {
                const baseRunLine = step.runLine ?? step.span.startLine;
                // AEGIS-005: Executing after downloading untrusted artifact in workflow_run
                if (isWorkflowRun && jobDownloadedArtifactInWorkflowRun) {
                    findings.push({
                        ruleId: 'AEGIS-005',
                        severity: 'critical',
                        cwe: 'CWE-494',
                        owaspCicd: 'CICD-SEC-08',
                        title: 'Privileged `workflow_run` executes script after downloading untrusted artifact',
                        message: 'Shell step runs in a privileged `workflow_run` job after `actions/download-artifact`. Unvalidated artifacts from fork PR runs can poison code execution or leak secrets.',
                        remediation: 'Treat downloaded artifacts purely as untrusted data (parse metadata safely with JSON schemas; never execute or source artifact binaries/scripts).',
                        filePath: doc.filePath,
                        line: baseRunLine,
                        endLine: step.span.endLine,
                        column: 1,
                        jobId: job.id,
                        stepIndex: step.index,
                        autoFixable: false,
                    });
                    jobDownloadedArtifactInWorkflowRun = false; // report once per download
                }
                // AEGIS-002: Direct & Multi-hop ${ { ... } } expression injection inside run:
                const runExprs = extractExpressions(step.run, baseRunLine);
                const reportedExprs = new Set();
                for (const occ of runExprs) {
                    if (reportedExprs.has(occ.raw))
                        continue;
                    const taint = resolveExpressionTaint(occ.inner, job.id, taintGraph);
                    if (taint) {
                        reportedExprs.add(occ.raw);
                        findings.push({
                            ruleId: 'AEGIS-002',
                            severity: 'critical',
                            cwe: 'CWE-78',
                            owaspCicd: 'CICD-SEC-03',
                            title: taint.taintPath.length > 1
                                ? `Multi-hop tainted expression \`${occ.raw}\` injected into shell \`run:\``
                                : `Untrusted expression \`${occ.raw}\` interpolated directly in shell \`run:\``,
                            message: taint.taintPath.length > 1
                                ? `Tainted data from \`${taint.matchedPath}\` propagates across (${taint.taintPath.join(' -> ')}) into shell command execution, enabling arbitrary command injection.`
                                : `\`${occ.raw}\` is evaluated before bash/pwsh sees the script. A crafted title, body, branch, or comment containing \`$(...)\` or quotes achieves immediate RCE.`,
                            remediation: 'Bind `${{ ... }}` into a step `env:` variable and reference it safely quoted as `"$ENV_VAR"` in `run:`.',
                            filePath: doc.filePath,
                            line: occ.line,
                            endLine: occ.line,
                            column: occ.column,
                            jobId: job.id,
                            stepIndex: step.index,
                            taintPath: taint.taintPath,
                            autoFixable: true,
                        });
                    }
                    // AEGIS-009: Secret handling checks in run:
                    if (/\btojson\s*\(\s*secrets\s*\)/i.test(occ.inner)) {
                        findings.push({
                            ruleId: 'AEGIS-009',
                            severity: 'critical',
                            cwe: 'CWE-200',
                            owaspCicd: 'CICD-SEC-06',
                            title: 'Bulk `toJSON(secrets)` exposure inside shell step',
                            message: 'Serializing the entire `secrets` context risks leaking every repository and organization secret into logs or child processes.',
                            remediation: 'Pass only the exact required secret via step `env:`.',
                            filePath: doc.filePath,
                            line: occ.line,
                            endLine: occ.line,
                            column: occ.column,
                            jobId: job.id,
                            stepIndex: step.index,
                            autoFixable: false,
                        });
                    }
                    else if (/\bsecrets\.[a-zA-Z0-9_]+\b/.test(occ.inner)) {
                        findings.push({
                            ruleId: 'AEGIS-009',
                            severity: isPrTarget ? 'critical' : 'medium',
                            cwe: 'CWE-200',
                            owaspCicd: 'CICD-SEC-06',
                            title: `Secret \`${occ.raw}\` interpolated directly into shell command line`,
                            message: isPrTarget
                                ? 'Secret passed directly inside shell command on `pull_request_target`.'
                                : 'Interpolating `${{ secrets.* }}` inline in `run:` can expose structured JSON secrets or command arguments in process tables and bypass safe quoting.',
                            remediation: 'Move `${{ secrets.* }}` into `env:` and read `"$SECRET_ENV"` inside the script.',
                            filePath: doc.filePath,
                            line: occ.line,
                            endLine: occ.line,
                            column: occ.column,
                            jobId: job.id,
                            stepIndex: step.index,
                            autoFixable: false,
                        });
                    }
                }
                // AEGIS-006: Unsafe $GITHUB_ENV or $GITHUB_PATH modification
                const runLines = step.run.split('\n');
                runLines.forEach((lineStr, idxOffset) => {
                    const lineNo = baseRunLine + idxOffset;
                    if (/>>\s*["']?\$[{]?(?:GITHUB_ENV|GITHUB_PATH)[}]?["']?/.test(lineStr)) {
                        // Flag if the line also interpolates untrusted data or lacks heredoc EOF safety on dynamic var
                        const lineExprs = extractExpressions(lineStr, lineNo);
                        const hasTaintedExpr = lineExprs.some((o) => matchDirectUntrustedSource(o.inner) || resolveExpressionTaint(o.inner, job.id, taintGraph));
                        const hasDynamicVar = /\$[A-Za-z_{]/.test(lineStr.replace(/\$[{]?(?:GITHUB_ENV|GITHUB_PATH)[}]?/g, ''));
                        if (hasTaintedExpr || (hasDynamicVar && !lineStr.includes('<<'))) {
                            findings.push({
                                ruleId: 'AEGIS-006',
                                severity: hasTaintedExpr ? 'critical' : 'high',
                                cwe: 'CWE-74',
                                owaspCicd: 'CICD-SEC-03',
                                title: 'Unsafe `$GITHUB_ENV` / `$GITHUB_PATH` append allows environment variable poisoning',
                                message: 'Writing dynamic or untrusted values into `$GITHUB_ENV` / `$GITHUB_PATH` without a randomized heredoc delimiter enables `LD_PRELOAD`, `NODE_OPTIONS`, or `PATH` hijacking across all subsequent steps.',
                                remediation: 'Sanitize newlines or write via a unique random delimiter (`{ echo "KEY<<$EOF"; printf "%s\\n" "$VAL"; echo "$EOF"; } >> "$GITHUB_ENV"`).',
                                filePath: doc.filePath,
                                line: lineNo,
                                endLine: lineNo,
                                column: 1,
                                jobId: job.id,
                                stepIndex: step.index,
                                autoFixable: false,
                            });
                        }
                    }
                    // AEGIS-008: Remote pipe-to-shell (curl|sh, wget|bash)
                    if (/(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash|python3?|node)\b/i.test(lineStr)) {
                        findings.push({
                            ruleId: 'AEGIS-008',
                            severity: 'high',
                            cwe: 'CWE-829',
                            owaspCicd: 'CICD-SEC-08',
                            title: 'Unverified remote script piped directly into shell interpreter',
                            message: `Executing unverified remote script (\`${lineStr.trim().slice(0, 72)}\`) trusts external TLS/DNS servers without checksum verification.`,
                            remediation: 'Download release binary/tarball, verify SHA-256 digest against a pinned checksum, then execute.',
                            filePath: doc.filePath,
                            line: lineNo,
                            endLine: lineNo,
                            column: 1,
                            jobId: job.id,
                            stepIndex: step.index,
                            autoFixable: false,
                        });
                    }
                });
            }
        }
    }
    // Sort findings by severity then line number
    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || a.line - b.line);
    const summary = {
        total: findings.length,
        critical: findings.filter((f) => f.severity === 'critical').length,
        high: findings.filter((f) => f.severity === 'high').length,
        medium: findings.filter((f) => f.severity === 'medium').length,
        low: findings.filter((f) => f.severity === 'low').length,
    };
    const { score, grade, breakdown } = computeScores(findings);
    const taintedStepOutputs = {};
    for (const [k, v] of taintGraph.stepOutputsTainted.entries()) {
        taintedStepOutputs[k] = v.taintPath;
    }
    const taintedJobOutputs = {};
    for (const [k, v] of taintGraph.jobOutputsTainted.entries()) {
        taintedJobOutputs[k] = v.taintPath;
    }
    return {
        score,
        grade,
        breakdown,
        summary,
        findings,
        taintGraph: {
            taintedStepOutputs,
            taintedJobOutputs,
        },
    };
}
