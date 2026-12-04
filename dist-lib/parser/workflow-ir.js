import { parseYamlAst } from './yaml-ast.js';
function getChild(node, key) {
    if (!node || node.kind !== 'map' || !node.children)
        return undefined;
    return node.children.get(key);
}
function asString(node) {
    if (!node || node.kind !== 'scalar')
        return undefined;
    if (node.value === null)
        return undefined;
    return String(node.value);
}
function parsePermissions(node) {
    if (!node)
        return null;
    if (node.kind === 'scalar') {
        const val = String(node.value ?? '').trim();
        if (val === 'read-all' || val === 'write-all')
            return val;
        const map = new Map();
        if (val)
            map.set('_shorthand', val);
        return map;
    }
    if (node.kind === 'map' && node.children) {
        const map = new Map();
        for (const [k, v] of node.children.entries()) {
            map.set(k, String(v.value ?? ''));
        }
        return map;
    }
    return null;
}
function parseStringMap(node) {
    const out = new Map();
    if (!node || node.kind !== 'map' || !node.children)
        return out;
    for (const [k, v] of node.children.entries()) {
        out.set(k, {
            value: v.value === null ? '' : String(v.value),
            line: v.span.startLine,
        });
    }
    return out;
}
function parseStringArray(node) {
    if (!node)
        return [];
    if (node.kind === 'scalar' && node.value !== null) {
        return [String(node.value)];
    }
    if (node.kind === 'seq' && node.items) {
        return node.items
            .map((it) => (it.value === null ? '' : String(it.value)))
            .filter(Boolean);
    }
    return [];
}
function computeMatrixFactor(strategyNode) {
    const matrixNode = getChild(strategyNode, 'matrix');
    if (!matrixNode || matrixNode.kind !== 'map' || !matrixNode.children) {
        return { hasMatrix: false, factor: 1 };
    }
    let combinations = 1;
    let axisCount = 0;
    for (const [k, valNode] of matrixNode.children.entries()) {
        if (k === 'include' || k === 'exclude')
            continue;
        if (valNode.kind === 'seq' && valNode.items && valNode.items.length > 0) {
            combinations *= valNode.items.length;
            axisCount++;
        }
    }
    const includeNode = getChild(matrixNode, 'include');
    const includeExtra = includeNode?.kind === 'seq' && includeNode.items ? includeNode.items.length : 0;
    const total = axisCount === 0 ? Math.max(1, includeExtra) : combinations;
    return { hasMatrix: true, factor: Math.min(256, Math.max(1, total)) };
}
function parseTriggers(onNode) {
    if (!onNode)
        return [];
    if (onNode.kind === 'scalar' && onNode.value !== null) {
        return [{ name: String(onNode.value), line: onNode.span.startLine }];
    }
    if (onNode.kind === 'seq' && onNode.items) {
        return onNode.items
            .filter((it) => it.value !== null)
            .map((it) => ({ name: String(it.value), line: it.span.startLine, config: it }));
    }
    if (onNode.kind === 'map' && onNode.children) {
        const list = [];
        for (const [k, cfg] of onNode.children.entries()) {
            list.push({ name: k, line: cfg.span.startLine > 1 ? cfg.span.startLine : onNode.span.startLine, config: cfg });
        }
        return list;
    }
    return [];
}
function parseSteps(stepsNode) {
    if (!stepsNode || stepsNode.kind !== 'seq' || !stepsNode.items)
        return [];
    const out = [];
    stepsNode.items.forEach((stepNode, idx) => {
        if (stepNode.kind !== 'map')
            return;
        const idNode = getChild(stepNode, 'id');
        const nameNode = getChild(stepNode, 'name');
        const usesNode = getChild(stepNode, 'uses');
        const runNode = getChild(stepNode, 'run');
        const ifNode = getChild(stepNode, 'if');
        const shellNode = getChild(stepNode, 'shell');
        const withNode = getChild(stepNode, 'with');
        const envNode = getChild(stepNode, 'env');
        out.push({
            index: idx,
            id: asString(idNode),
            name: asString(nameNode),
            uses: asString(usesNode),
            usesLine: usesNode?.span.startLine,
            run: asString(runNode),
            runLine: runNode?.span.startLine,
            runIndent: runNode?.span.startCol ? runNode.span.startCol - 1 : undefined,
            ifExpr: asString(ifNode),
            ifLine: ifNode?.span.startLine,
            shell: asString(shellNode),
            withArgs: parseStringMap(withNode),
            withLine: withNode?.span.startLine,
            envVars: parseStringMap(envNode),
            envLine: envNode?.span.startLine,
            span: stepNode.span,
            indent: Math.max(0, stepNode.span.startCol - 1),
        });
    });
    return out;
}
export function compileWorkflowIR(source, filePath = '.github/workflows/ci.yml') {
    const rawLines = source.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    const root = parseYamlAst(source);
    const warnings = [];
    const name = asString(getChild(root, 'name'));
    const onNode = getChild(root, 'on') ?? getChild(root, 'true');
    const triggers = parseTriggers(onNode);
    if (triggers.length === 0) {
        warnings.push('No workflow "on" triggers found.');
    }
    const permNode = getChild(root, 'permissions');
    const topPermissions = parsePermissions(permNode);
    const concurrencyNode = getChild(root, 'concurrency');
    let concurrencyCancel;
    if (concurrencyNode?.kind === 'map') {
        const cancelNode = getChild(concurrencyNode, 'cancel-in-progress');
        if (cancelNode?.kind === 'scalar' && typeof cancelNode.value === 'boolean') {
            concurrencyCancel = cancelNode.value;
        }
    }
    const topEnv = parseStringMap(getChild(root, 'env'));
    const jobsNode = getChild(root, 'jobs');
    const jobs = [];
    if (jobsNode && jobsNode.kind === 'map' && jobsNode.children) {
        for (const [jobId, jobNode] of jobsNode.children.entries()) {
            if (jobNode.kind !== 'map')
                continue;
            const runsOnNode = getChild(jobNode, 'runs-on');
            const needsNode = getChild(jobNode, 'needs');
            const jobPermNode = getChild(jobNode, 'permissions');
            const timeoutNode = getChild(jobNode, 'timeout-minutes');
            const envProtectionNode = getChild(jobNode, 'environment');
            const strategyNode = getChild(jobNode, 'strategy');
            const outputsNode = getChild(jobNode, 'outputs');
            const jobEnvNode = getChild(jobNode, 'env');
            const stepsNode = getChild(jobNode, 'steps');
            const containerNode = getChild(jobNode, 'container');
            const servicesNode = getChild(jobNode, 'services');
            const containerImages = [];
            if (containerNode) {
                if (containerNode.kind === 'scalar' && containerNode.value !== null) {
                    containerImages.push({
                        label: 'container',
                        image: String(containerNode.value),
                        line: containerNode.span.startLine,
                    });
                }
                else if (containerNode.kind === 'map') {
                    const imgNode = getChild(containerNode, 'image');
                    const imgStr = asString(imgNode);
                    if (imgStr) {
                        containerImages.push({
                            label: 'container',
                            image: imgStr,
                            line: imgNode?.span.startLine ?? containerNode.span.startLine,
                        });
                    }
                }
            }
            if (servicesNode && servicesNode.kind === 'map' && servicesNode.children) {
                for (const [svcName, svcNode] of servicesNode.children.entries()) {
                    if (svcNode.kind === 'scalar' && svcNode.value !== null) {
                        containerImages.push({
                            label: `services.${svcName}`,
                            image: String(svcNode.value),
                            line: svcNode.span.startLine,
                        });
                    }
                    else if (svcNode.kind === 'map') {
                        const imgNode = getChild(svcNode, 'image');
                        const imgStr = asString(imgNode);
                        if (imgStr) {
                            containerImages.push({
                                label: `services.${svcName}`,
                                image: imgStr,
                                line: imgNode?.span.startLine ?? svcNode.span.startLine,
                            });
                        }
                    }
                }
            }
            const { hasMatrix, factor } = computeMatrixFactor(strategyNode);
            let environmentName;
            if (envProtectionNode?.kind === 'scalar' && envProtectionNode.value !== null) {
                environmentName = String(envProtectionNode.value);
            }
            else if (envProtectionNode?.kind === 'map') {
                environmentName = asString(getChild(envProtectionNode, 'name')) ?? 'configured';
            }
            const timeoutVal = timeoutNode?.kind === 'scalar' && typeof timeoutNode.value === 'number'
                ? timeoutNode.value
                : undefined;
            jobs.push({
                id: jobId,
                name: asString(getChild(jobNode, 'name')),
                ifExpr: asString(getChild(jobNode, 'if')),
                line: jobNode.span.startLine,
                indent: Math.max(0, jobNode.span.startCol - 1),
                runsOn: parseStringArray(runsOnNode),
                runsOnLine: runsOnNode?.span.startLine,
                needs: parseStringArray(needsNode),
                needsLine: needsNode?.span.startLine,
                permissions: parsePermissions(jobPermNode),
                permissionsLine: jobPermNode?.span.startLine,
                timeoutMinutes: timeoutVal,
                timeoutLine: timeoutNode?.span.startLine,
                environment: environmentName,
                environmentLine: envProtectionNode?.span.startLine,
                hasMatrix,
                matrixFactor: factor,
                outputs: parseStringMap(outputsNode),
                outputsLine: outputsNode?.span.startLine,
                containerImages,
                envVars: parseStringMap(jobEnvNode),
                steps: parseSteps(stepsNode),
                span: jobNode.span,
            });
        }
    }
    return {
        filePath,
        rawText: source,
        rawLines,
        name,
        triggers,
        topPermissions,
        topPermissionsLine: permNode?.span.startLine,
        hasConcurrency: Boolean(concurrencyNode),
        concurrencyCancelInProgress: concurrencyCancel,
        concurrencyLine: concurrencyNode?.span.startLine,
        topEnv,
        jobs,
        parseWarnings: warnings,
    };
}
