function stripCommentOutsideQuotes(line) {
    let quote = null;
    let escape = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (quote === '"') {
            if (escape) {
                escape = false;
            }
            else if (ch === '\\') {
                escape = true;
            }
            else if (ch === '"') {
                quote = null;
            }
            continue;
        }
        if (quote === "'") {
            if (ch === "'") {
                if (line[i + 1] === "'") {
                    i++;
                }
                else {
                    quote = null;
                }
            }
            continue;
        }
        if (ch === '"' || ch === "'") {
            quote = ch;
        }
        else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
            return line.slice(0, i);
        }
    }
    return line;
}
function findUnquotedColon(text) {
    let quote = null;
    let escape = false;
    let braceDepth = 0;
    let bracketDepth = 0;
    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (quote === '"') {
            if (escape)
                escape = false;
            else if (ch === '\\')
                escape = true;
            else if (ch === '"')
                quote = null;
            continue;
        }
        if (quote === "'") {
            if (ch === "'") {
                if (text[i + 1] === "'")
                    i++;
                else
                    quote = null;
            }
            continue;
        }
        if (ch === '"' || ch === "'") {
            quote = ch;
            continue;
        }
        if (ch === '{')
            braceDepth++;
        else if (ch === '}' && braceDepth > 0)
            braceDepth--;
        else if (ch === '[')
            bracketDepth++;
        else if (ch === ']' && bracketDepth > 0)
            bracketDepth--;
        else if (ch === ':' && braceDepth === 0 && bracketDepth === 0) {
            const next = text[i + 1];
            if (next === undefined || next === ' ' || next === '\t') {
                return i;
            }
        }
    }
    return -1;
}
export function unquoteScalar(raw) {
    const s = raw.trim();
    if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
        return s
            .slice(1, -1)
            .replace(/\\n/g, '\n')
            .replace(/\\r/g, '\r')
            .replace(/\\t/g, '\t')
            .replace(/\\"/g, '"')
            .replace(/\\\\/g, '\\');
    }
    if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
        return s.slice(1, -1).replace(/''/g, "'");
    }
    return s;
}
function parseScalarValue(raw) {
    const trimmed = raw.trim();
    if (trimmed === '' || trimmed === 'null' || trimmed === '~')
        return null;
    if (trimmed === 'true')
        return true;
    if (trimmed === 'false')
        return false;
    if ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
        (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
        return unquoteScalar(trimmed);
    }
    if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
        const num = Number(trimmed);
        if (!Number.isNaN(num))
            return num;
    }
    return trimmed;
}
function splitTopLevel(inner, sep) {
    const parts = [];
    let current = '';
    let quote = null;
    let escape = false;
    let depth = 0;
    for (let i = 0; i < inner.length; i++) {
        const ch = inner[i];
        if (quote === '"') {
            current += ch;
            if (escape)
                escape = false;
            else if (ch === '\\')
                escape = true;
            else if (ch === '"')
                quote = null;
            continue;
        }
        if (quote === "'") {
            current += ch;
            if (ch === "'") {
                if (inner[i + 1] === "'") {
                    current += "'";
                    i++;
                }
                else {
                    quote = null;
                }
            }
            continue;
        }
        if (ch === '"' || ch === "'") {
            quote = ch;
            current += ch;
            continue;
        }
        if (ch === '[' || ch === '{')
            depth++;
        else if ((ch === ']' || ch === '}') && depth > 0)
            depth--;
        if (depth === 0 && ch === sep) {
            if (current.trim().length > 0)
                parts.push(current.trim());
            current = '';
        }
        else {
            current += ch;
        }
    }
    if (current.trim().length > 0)
        parts.push(current.trim());
    return parts;
}
function parseInlineNode(text, span) {
    const trimmed = text.trim();
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
        const inner = trimmed.slice(1, -1).trim();
        const parts = inner ? splitTopLevel(inner, ',') : [];
        const items = parts.map((p) => parseInlineNode(p, span));
        return {
            kind: 'seq',
            items,
            value: items.map((it) => it.value),
            raw: trimmed,
            span,
        };
    }
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
        const inner = trimmed.slice(1, -1).trim();
        const parts = inner ? splitTopLevel(inner, ',') : [];
        const children = new Map();
        const obj = {};
        for (const part of parts) {
            const idx = findUnquotedColon(part);
            if (idx > 0) {
                const k = unquoteScalar(part.slice(0, idx));
                const vRaw = part.slice(idx + 1).trim();
                const child = parseInlineNode(vRaw, span);
                children.set(k, child);
                obj[k] = child.value;
            }
        }
        return {
            kind: 'map',
            children,
            value: obj,
            raw: trimmed,
            span,
        };
    }
    return {
        kind: 'scalar',
        value: parseScalarValue(trimmed),
        raw: trimmed,
        span,
    };
}
function buildLines(source) {
    const normalized = source.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const allRaw = normalized.split('\n');
    const significant = [];
    for (let i = 0; i < allRaw.length; i++) {
        const rawLine = allRaw[i];
        const noComment = stripCommentOutsideQuotes(rawLine);
        const trimmed = noComment.trim();
        if (!trimmed || trimmed === '---' || trimmed === '...')
            continue;
        const indent = noComment.length - noComment.trimStart().length;
        significant.push({
            lineNo: i + 1,
            raw: noComment,
            indent,
            trimmed,
        });
    }
    return { allRaw, significant };
}
class YamlParser {
    allRaw;
    lines;
    cursor = 0;
    constructor(source) {
        const built = buildLines(source);
        this.allRaw = built.allRaw;
        this.lines = built.significant;
    }
    parseDocument() {
        if (this.lines.length === 0) {
            return {
                kind: 'map',
                children: new Map(),
                value: {},
                span: { startLine: 1, startCol: 1, endLine: 1, endCol: 1 },
            };
        }
        const first = this.lines[0];
        if (first.trimmed.startsWith('- ') || first.trimmed === '-') {
            return this.parseSequence(first.indent);
        }
        return this.parseMapping(first.indent);
    }
    peek() {
        return this.lines[this.cursor];
    }
    parseBlockScalar(headerLineNo, parentIndent, indicator) {
        const style = indicator.trim();
        const folded = style.startsWith('>');
        const chompStrip = style.includes('-');
        const collected = [];
        let minContentIndent = null;
        let lastLineNo = headerLineNo;
        let rawIdx = headerLineNo; // 0-based index of the NEXT line after headerLineNo (1-based)
        while (rawIdx < this.allRaw.length) {
            const lineText = this.allRaw[rawIdx];
            if (lineText.trim().length === 0) {
                collected.push('');
                rawIdx++;
                continue;
            }
            const lineIndent = lineText.length - lineText.trimStart().length;
            if (lineIndent <= parentIndent) {
                break;
            }
            if (minContentIndent === null) {
                minContentIndent = lineIndent;
            }
            const cut = Math.min(minContentIndent, lineIndent);
            collected.push(lineText.slice(cut));
            lastLineNo = rawIdx + 1;
            rawIdx++;
        }
        // Advance significant cursor past any consumed block-scalar lines
        while (this.cursor < this.lines.length && this.lines[this.cursor].lineNo <= rawIdx) {
            this.cursor++;
        }
        while (chompStrip && collected.length > 0 && collected[collected.length - 1] === '') {
            collected.pop();
        }
        const joined = folded ? collected.join(' ').trim() : collected.join('\n');
        return {
            kind: 'scalar',
            value: joined,
            raw: joined,
            span: {
                startLine: headerLineNo + 1,
                startCol: (minContentIndent ?? parentIndent + 2) + 1,
                endLine: Math.max(headerLineNo + 1, lastLineNo),
                endCol: 1,
            },
        };
    }
    parseMapping(expectedIndent) {
        const children = new Map();
        const obj = {};
        const startLine = this.peek()?.lineNo ?? 1;
        let endLine = startLine;
        while (this.cursor < this.lines.length) {
            const line = this.peek();
            if (line.indent < expectedIndent)
                break;
            if (line.indent > expectedIndent) {
                // Unexpected extra indent at mapping root; skip safely rather than hanging
                this.cursor++;
                continue;
            }
            if (line.trimmed.startsWith('- ') || line.trimmed === '-') {
                break;
            }
            const colonIdx = findUnquotedColon(line.trimmed);
            if (colonIdx === -1) {
                this.cursor++;
                continue;
            }
            const key = unquoteScalar(line.trimmed.slice(0, colonIdx));
            const rest = line.trimmed.slice(colonIdx + 1).trim();
            const keyStartCol = line.indent + 1;
            this.cursor++;
            let valNode;
            if (rest === '|' || rest === '|-' || rest === '|+' || rest === '>' || rest === '>-' || rest === '>+') {
                valNode = this.parseBlockScalar(line.lineNo, line.indent, rest);
            }
            else if (rest.length > 0) {
                valNode = parseInlineNode(rest, {
                    startLine: line.lineNo,
                    startCol: keyStartCol + colonIdx + 2,
                    endLine: line.lineNo,
                    endCol: line.raw.length,
                });
            }
            else {
                const next = this.peek();
                if (next && (next.indent > line.indent || (next.indent === line.indent && (next.trimmed.startsWith('- ') || next.trimmed === '-')))) {
                    if (next.trimmed.startsWith('- ') || next.trimmed === '-') {
                        valNode = this.parseSequence(next.indent);
                    }
                    else {
                        valNode = this.parseMapping(next.indent);
                    }
                }
                else {
                    valNode = {
                        kind: 'scalar',
                        value: null,
                        raw: '',
                        span: {
                            startLine: line.lineNo,
                            startCol: keyStartCol,
                            endLine: line.lineNo,
                            endCol: line.raw.length,
                        },
                    };
                }
            }
            children.set(key, valNode);
            obj[key] = valNode.value;
            endLine = Math.max(endLine, valNode.span.endLine);
        }
        return {
            kind: 'map',
            children,
            value: obj,
            span: { startLine, startCol: expectedIndent + 1, endLine, endCol: 1 },
        };
    }
    parseSequence(expectedIndent) {
        const items = [];
        const startLine = this.peek()?.lineNo ?? 1;
        let endLine = startLine;
        while (this.cursor < this.lines.length) {
            const line = this.peek();
            if (line.indent < expectedIndent)
                break;
            if (line.indent > expectedIndent) {
                this.cursor++;
                continue;
            }
            if (!line.trimmed.startsWith('- ') && line.trimmed !== '-')
                break;
            const afterDash = line.trimmed === '-' ? '' : line.trimmed.slice(2).trim();
            const dashCol = line.indent + 1;
            this.cursor++;
            if (afterDash.length === 0) {
                const next = this.peek();
                if (next && next.indent > line.indent) {
                    const itemNode = next.trimmed.startsWith('- ') || next.trimmed === '-'
                        ? this.parseSequence(next.indent)
                        : this.parseMapping(next.indent);
                    items.push(itemNode);
                    endLine = Math.max(endLine, itemNode.span.endLine);
                }
                else {
                    const emptyNode = {
                        kind: 'scalar',
                        value: null,
                        span: { startLine: line.lineNo, startCol: dashCol, endLine: line.lineNo, endCol: line.raw.length },
                    };
                    items.push(emptyNode);
                    endLine = Math.max(endLine, line.lineNo);
                }
                continue;
            }
            const inlineColon = findUnquotedColon(afterDash);
            if (inlineColon > 0) {
                // Inline map entry starting on the `- key: val` line
                const firstKey = unquoteScalar(afterDash.slice(0, inlineColon));
                const firstRest = afterDash.slice(inlineColon + 1).trim();
                const itemIndent = line.indent + (line.raw.slice(line.indent).indexOf('-') + 2);
                const mapChildren = new Map();
                const mapObj = {};
                let firstVal;
                if (firstRest === '|' || firstRest === '|-' || firstRest === '|+' || firstRest === '>' || firstRest === '>-' || firstRest === '>+') {
                    firstVal = this.parseBlockScalar(line.lineNo, itemIndent - 1, firstRest);
                }
                else if (firstRest.length > 0) {
                    firstVal = parseInlineNode(firstRest, {
                        startLine: line.lineNo,
                        startCol: dashCol + 2 + inlineColon + 2,
                        endLine: line.lineNo,
                        endCol: line.raw.length,
                    });
                }
                else {
                    const next = this.peek();
                    if (next && next.indent > itemIndent) {
                        firstVal =
                            next.trimmed.startsWith('- ') || next.trimmed === '-'
                                ? this.parseSequence(next.indent)
                                : this.parseMapping(next.indent);
                    }
                    else {
                        firstVal = {
                            kind: 'scalar',
                            value: null,
                            span: { startLine: line.lineNo, startCol: dashCol, endLine: line.lineNo, endCol: line.raw.length },
                        };
                    }
                }
                mapChildren.set(firstKey, firstVal);
                mapObj[firstKey] = firstVal.value;
                let itemEndLine = Math.max(line.lineNo, firstVal.span.endLine);
                // Parse sibling keys belonging to the same sequence-item mapping
                const next = this.peek();
                if (next && next.indent >= itemIndent && !next.trimmed.startsWith('- ') && next.trimmed !== '-') {
                    const restMap = this.parseMapping(next.indent);
                    if (restMap.children) {
                        for (const [k, v] of restMap.children.entries()) {
                            mapChildren.set(k, v);
                            mapObj[k] = v.value;
                        }
                        itemEndLine = Math.max(itemEndLine, restMap.span.endLine);
                    }
                }
                items.push({
                    kind: 'map',
                    children: mapChildren,
                    value: mapObj,
                    span: { startLine: line.lineNo, startCol: dashCol, endLine: itemEndLine, endCol: 1 },
                });
                endLine = Math.max(endLine, itemEndLine);
            }
            else {
                const scalarNode = parseInlineNode(afterDash, {
                    startLine: line.lineNo,
                    startCol: dashCol + 2,
                    endLine: line.lineNo,
                    endCol: line.raw.length,
                });
                items.push(scalarNode);
                endLine = Math.max(endLine, scalarNode.span.endLine);
            }
        }
        return {
            kind: 'seq',
            items,
            value: items.map((it) => it.value),
            span: { startLine, startCol: expectedIndent + 1, endLine, endCol: 1 },
        };
    }
}
export function parseYamlAst(source) {
    return new YamlParser(source).parseDocument();
}
