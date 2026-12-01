import { resolvePinnedSha } from '../data/pinned-actions.js';
import { buildTaintGraph, extractExpressions, resolveExpressionTaint, } from '../expression/taint-engine.js';
import { compileWorkflowIR } from '../parser/workflow-ir.js';
import { evaluateSecurityRules } from '../rules/rule-engine.js';
function toEnvVarIdentifier(rawInner, used) {
    const tokens = rawInner
        .replace(/[^a-zA-Z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '')
        .toUpperCase()
        .replace(/^GITHUB_EVENT_/, '')
        .replace(/^GITHUB_/, '');
    const base = `AEGIS_INPUT_${tokens || 'EXPR'}`.slice(0, 42);
    let candidate = base;
    let n = 2;
    while (used.has(candidate)) {
        candidate = `${base}_${n++}`;
    }
    used.add(candidate);
    return candidate;
}
export function createUnifiedDiff(original, modified, filePath) {
    const a = original.replace(/\r\n/g, '\n').split('\n');
    const b = modified.replace(/\r\n/g, '\n').split('\n');
    if (original.replace(/\r\n/g, '\n') === modified.replace(/\r\n/g, '\n')) {
        return '';
    }
    // Compute LCS-based minimal diff for readable hunks
    const n = a.length;
    const m = b.length;
    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
        for (let j = m - 1; j >= 0; j--) {
            if (a[i] === b[j]) {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            }
            else {
                dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
            }
        }
    }
    const ops = [];
    let i = 0;
    let j = 0;
    let oldNo = 1;
    let newNo = 1;
    while (i < n && j < m) {
        if (a[i] === b[j]) {
            ops.push({ kind: ' ', line: a[i], oldNo: oldNo++, newNo: newNo++ });
            i++;
            j++;
        }
        else if (dp[i + 1][j] >= dp[i][j + 1]) {
            ops.push({ kind: '-', line: a[i], oldNo: oldNo++, newNo });
            i++;
        }
        else {
            ops.push({ kind: '+', line: b[j], oldNo, newNo: newNo++ });
            j++;
        }
    }
    while (i < n)
        ops.push({ kind: '-', line: a[i++], oldNo: oldNo++, newNo });
    while (j < m)
        ops.push({ kind: '+', line: b[j++], oldNo, newNo: newNo++ });
    const out = [`--- a/${filePath}`, `+++ b/${filePath}`];
    const ctx = 3;
    let idx = 0;
    while (idx < ops.length) {
        if (ops[idx].kind === ' ') {
            idx++;
            continue;
        }
        const start = Math.max(0, idx - ctx);
        let end = idx;
        while (end < ops.length) {
            if (ops[end].kind !== ' ') {
                end++;
                continue;
            }
            // Look ahead up to 2*ctx context lines for next change
            let nextChange = -1;
            for (let k = end; k < Math.min(ops.length, end + ctx * 2 + 1); k++) {
                if (ops[k].kind !== ' ') {
                    nextChange = k;
                    break;
                }
            }
            if (nextChange !== -1) {
                end = nextChange + 1;
            }
            else {
                end = Math.min(ops.length, end + ctx);
                break;
            }
        }
        const slice = ops.slice(start, end);
        const oldStart = slice[0].oldNo;
        const newStart = slice[0].newNo;
        const oldCount = slice.filter((o) => o.kind !== '+').length;
        const newCount = slice.filter((o) => o.kind !== '-').length;
        out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
        for (const op of slice) {
            out.push(`${op.kind}${op.line}`);
        }
        idx = end;
    }
    return out.join('\n');
}
function passPinActionShas(text, filePath, fixes) {
    const doc = compileWorkflowIR(text, filePath);
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    for (const job of doc.jobs) {
        for (const step of job.steps) {
            if (!step.uses || !step.usesLine)
                continue;
            const pinned = resolvePinnedSha(step.uses);
            if (!pinned)
                continue;
            const idx = step.usesLine - 1;
            const origLine = lines[idx];
            if (!origLine)
                continue;
            const updated = origLine.replace(/(\buses:\s*)(['"]?)([^'"#\s]+)(['"]?)(\s*(?:#.*)?)?$/, (_m, prefix, q1, _ref, q2) => `${prefix}${q1}${pinned.actionSlug}@${pinned.sha}${q2} # ${pinned.tagLabel}`);
            if (updated !== origLine) {
                lines[idx] = updated;
                fixes.push({
                    ruleId: 'AEGIS-003',
                    line: step.usesLine,
                    description: `Pinned ${pinned.actionSlug}@${pinned.currentRef} -> ${pinned.sha.slice(0, 12)}... (${pinned.tagLabel})`,
                });
            }
        }
    }
    return lines.join('\n');
}
function passInjectSafeStepEnv(text, filePath, fixes) {
    // Re-compile repeatedly as each edited step shifts downstream lines cleanly
    let currentText = text.replace(/\r\n/g, '\n');
    for (let guard = 0; guard < 40; guard++) {
        const doc = compileWorkflowIR(currentText, filePath);
        const taintGraph = buildTaintGraph(doc);
        let edited = false;
        for (const job of doc.jobs) {
            for (const step of job.steps) {
                if (!step.run || !step.runLine)
                    continue;
                const occs = extractExpressions(step.run, step.runLine);
                const taintedExprs = new Map();
                const usedVars = new Set(step.envVars.keys());
                for (const occ of occs) {
                    const hit = resolveExpressionTaint(occ.inner, job.id, taintGraph);
                    if (hit && !taintedExprs.has(occ.raw)) {
                        taintedExprs.set(occ.raw, toEnvVarIdentifier(occ.inner, usedVars));
                    }
                }
                if (taintedExprs.size === 0)
                    continue;
                const lines = currentText.split('\n');
                // Replace untrusted ${{ ... }} occurrences within step's run span lines
                const runStartIdx = Math.max(0, (step.runLine ?? step.span.startLine) - 1);
                const runEndIdx = Math.min(lines.length - 1, step.span.endLine - 1);
                let replacedAny = false;
                for (let li = runStartIdx; li <= runEndIdx; li++) {
                    let lineStr = lines[li];
                    for (const [rawExpr, envVar] of taintedExprs.entries()) {
                        if (lineStr.includes(rawExpr)) {
                            // Avoid double quoting if already wrapped in "..."
                            const escaped = rawExpr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                            lineStr = lineStr.replace(new RegExp(`"${escaped}"`, 'g'), `"$${envVar}"`);
                            lineStr = lineStr.replace(new RegExp(`'${escaped}'`, 'g'), `"$${envVar}"`);
                            lineStr = lineStr.replace(new RegExp(escaped, 'g'), `"$${envVar}"`);
                            replacedAny = true;
                        }
                    }
                    lines[li] = lineStr;
                }
                if (!replacedAny)
                    continue;
                // Add env bindings cleanly under `env:` or right before `run:`
                const indentStr = findStepPropertyIndent(lines, step);
                const envEntries = [...taintedExprs.entries()].map(([rawExpr, envVar]) => `${indentStr}  ${envVar}: ${rawExpr}`);
                if (step.envLine) {
                    lines.splice(step.envLine, 0, ...envEntries);
                }
                else {
                    // Find actual `run:` line index
                    let runKeyIdx = Math.max(0, runStartIdx - 1);
                    for (let k = step.span.startLine - 1; k <= runStartIdx; k++) {
                        if (/^\s*(?:-\s*)?run\s*:/.test(lines[k] ?? '')) {
                            runKeyIdx = k;
                            break;
                        }
                    }
                    lines.splice(runKeyIdx, 0, `${indentStr}env:`, ...envEntries);
                }
                fixes.push({
                    ruleId: 'AEGIS-002',
                    line: step.runLine,
                    description: `Neutralized ${taintedExprs.size} untrusted expression injection(s) via safe step env binding in job "${job.id}"`,
                });
                currentText = lines.join('\n');
                edited = true;
                break;
            }
            if (edited)
                break;
        }
        if (!edited)
            break;
    }
    return currentText;
}
function findStepPropertyIndent(lines, step) {
    const startIdx = step.span.startLine - 1;
    const endIdx = Math.min(lines.length - 1, step.span.endLine - 1);
    for (let i = startIdx; i <= endIdx; i++) {
        const l = lines[i] ?? '';
        const mDash = /^(\s*)-\s+[a-zA-Z0-9_-]+\s*:/.exec(l);
        if (mDash && i === startIdx) {
            return `${mDash[1]}  `;
        }
        const mKey = /^(\s+)(?:name|id|uses|with|env|run|if)\s*:/.exec(l);
        if (mKey && i > startIdx) {
            return mKey[1];
        }
    }
    return ' '.repeat(Math.max(6, step.indent));
}
function passAddPersistCredentialsFalse(text, filePath, fixes) {
    const doc = compileWorkflowIR(text, filePath);
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    // Collect edits descending by line number so indices never shift
    const insertions = [];
    for (const job of doc.jobs) {
        for (const step of job.steps) {
            if (!step.uses)
                continue;
            const cleanUses = step.uses.trim().replace(/^['"]|['"]$/g, '');
            if (!cleanUses.startsWith('actions/checkout@'))
                continue;
            const persistArg = step.withArgs.get('persist-credentials');
            if (persistArg && persistArg.value.toLowerCase() === 'false')
                continue;
            if (persistArg && persistArg.value.toLowerCase() === 'true') {
                const idx = persistArg.line - 1;
                lines[idx] = lines[idx].replace(/true/i, 'false');
                fixes.push({
                    ruleId: 'AEGIS-007',
                    line: persistArg.line,
                    description: `Set persist-credentials: false on actions/checkout in job "${job.id}"`,
                });
                continue;
            }
            const propIndent = findStepPropertyIndent(lines, step);
            if (step.withLine) {
                insertions.push({
                    afterIdx: step.withLine - 1,
                    insertLines: [`${propIndent}  persist-credentials: false`],
                    fix: {
                        ruleId: 'AEGIS-007',
                        line: step.withLine,
                        description: `Added persist-credentials: false to actions/checkout in job "${job.id}"`,
                    },
                });
            }
            else if (step.usesLine) {
                insertions.push({
                    afterIdx: step.usesLine - 1,
                    insertLines: [`${propIndent}with:`, `${propIndent}  persist-credentials: false`],
                    fix: {
                        ruleId: 'AEGIS-007',
                        line: step.usesLine,
                        description: `Added with.persist-credentials: false to actions/checkout in job "${job.id}"`,
                    },
                });
            }
        }
    }
    insertions.sort((a, b) => b.afterIdx - a.afterIdx);
    for (const ins of insertions) {
        lines.splice(ins.afterIdx + 1, 0, ...ins.insertLines);
        fixes.push(ins.fix);
    }
    return lines.join('\n');
}
function passAddJobTimeouts(text, filePath, fixes) {
    const doc = compileWorkflowIR(text, filePath);
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    const insertions = [];
    for (const job of doc.jobs) {
        if (job.timeoutMinutes !== undefined)
            continue;
        const jobLineIdx = job.line - 1;
        // Detect property indentation inside job block (e.g., 4 spaces for runs-on)
        let propIndent = ' '.repeat(job.indent + 2);
        for (let k = jobLineIdx + 1; k < Math.min(lines.length, job.span.endLine); k++) {
            const m = /^(\s+)[a-zA-Z0-9_-]+\s*:/.exec(lines[k] ?? '');
            if (m) {
                propIndent = m[1];
                break;
            }
        }
        const anchorLine = job.runsOnLine ?? job.line;
        insertions.push({
            afterIdx: anchorLine - 1,
            insertLines: [`${propIndent}timeout-minutes: 30`],
            fix: {
                ruleId: 'AEGIS-010',
                line: anchorLine,
                description: `Added timeout-minutes: 30 to job "${job.id}"`,
            },
        });
    }
    insertions.sort((a, b) => b.afterIdx - a.afterIdx);
    for (const ins of insertions) {
        lines.splice(ins.afterIdx + 1, 0, ...ins.insertLines);
        fixes.push(ins.fix);
    }
    return lines.join('\n');
}
function passAddTopPermissions(text, filePath, fixes) {
    const doc = compileWorkflowIR(text, filePath);
    if (doc.topPermissions !== null)
        return text;
    if (doc.jobs.length === 0)
        return text;
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    let jobsKeyIdx = -1;
    for (let i = 0; i < lines.length; i++) {
        if (/^jobs\s*:/.test(lines[i])) {
            jobsKeyIdx = i;
            break;
        }
    }
    if (jobsKeyIdx === -1)
        return text;
    lines.splice(jobsKeyIdx, 0, 'permissions:', '  contents: read', '');
    fixes.push({
        ruleId: 'AEGIS-004',
        line: jobsKeyIdx + 1,
        description: 'Added least-privilege top-level permissions (contents: read)',
    });
    return lines.join('\n');
}
export function autoHardenWorkflow(source, filePath = '.github/workflows/ci.yml') {
    const originalDoc = compileWorkflowIR(source, filePath);
    const beforeEval = evaluateSecurityRules(originalDoc);
    const fixes = [];
    let hardened = source.replace(/\r\n/g, '\n');
    hardened = passPinActionShas(hardened, filePath, fixes);
    hardened = passInjectSafeStepEnv(hardened, filePath, fixes);
    hardened = passAddPersistCredentialsFalse(hardened, filePath, fixes);
    hardened = passAddJobTimeouts(hardened, filePath, fixes);
    hardened = passAddTopPermissions(hardened, filePath, fixes);
    const afterDoc = compileWorkflowIR(hardened, filePath);
    const afterEval = evaluateSecurityRules(afterDoc);
    const diff = createUnifiedDiff(source, hardened, filePath);
    return {
        filePath,
        originalYaml: source,
        hardenedYaml: hardened,
        diff,
        appliedFixes: fixes,
        beforeAnalysis: {
            filePath,
            workflowName: originalDoc.name ?? filePath,
            score: beforeEval.score,
            grade: beforeEval.grade,
            breakdown: beforeEval.breakdown,
            summary: beforeEval.summary,
            findings: beforeEval.findings,
            taintGraph: beforeEval.taintGraph,
            document: originalDoc,
        },
        afterAnalysis: {
            filePath,
            workflowName: afterDoc.name ?? filePath,
            score: afterEval.score,
            grade: afterEval.grade,
            breakdown: afterEval.breakdown,
            summary: afterEval.summary,
            findings: afterEval.findings,
            taintGraph: afterEval.taintGraph,
            document: afterDoc,
        },
    };
}
