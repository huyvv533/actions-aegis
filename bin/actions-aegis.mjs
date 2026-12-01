#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import {
  analyzeWorkflow,
  autoHardenWorkflow,
  toMarkdownReport,
  toSarifReport,
} from '../dist-lib/index.js';

const VERSION = '1.0.0';
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 99 };

function printHelp() {
  console.log(`actions-aegis v${VERSION} — GitHub Actions Security Compiler & Auto-Hardener

Usage:
  actions-aegis scan [paths...] [options]

Options:
  --fix                   Write auto-hardened YAML back to scanned files in-place
  --diff                  Print unified diff for auto-fixable hardening patches
  --format <fmt>          Output format: text | json | sarif | markdown (default: text)
  --output <file>         Write formatted output to a file path
  --fail-on <severity>    Exit non-zero if finding >= severity: critical|high|medium|low|none (default: high)
  --github-annotations    Emit GitHub Actions ::error / ::warning workflow annotations
  --github-outputs        Write score/grade/counts to GITHUB_OUTPUT when running in CI
  -v, --version           Print version
  -h, --help              Show this help
`);
}

function collectYamlFiles(targets) {
  const files = new Set();
  const list = targets.length > 0 ? targets : ['.github/workflows'];

  for (const target of list) {
    const resolved = path.resolve(process.cwd(), target);
    if (!fs.existsSync(resolved)) continue;
    const stat = fs.statSync(resolved);
    if (stat.isFile()) {
      files.add(resolved);
    } else if (stat.isDirectory()) {
      const stack = [resolved];
      while (stack.length > 0) {
        const dir = stack.pop();
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            stack.push(full);
          } else if (entry.isFile() && /\.(yml|yaml)$/i.test(entry.name)) {
            files.add(full);
          }
        }
      }
    }
  }
  return [...files].sort();
}

function parseCliArgs(argv) {
  const opts = {
    command: 'scan',
    paths: [],
    fix: false,
    diff: false,
    format: 'text',
    output: '',
    failOn: 'high',
    githubAnnotations: false,
    githubOutputs: false,
    help: false,
    version: false,
  };

  let i = 0;
  if (argv[0] && !argv[0].startsWith('-')) {
    if (argv[0] === 'scan') {
      i = 1;
    }
  }

  for (; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '-v' || arg === '--version') opts.version = true;
    else if (arg === '--fix') opts.fix = true;
    else if (arg === '--diff') opts.diff = true;
    else if (arg === '--github-annotations') opts.githubAnnotations = true;
    else if (arg === '--github-outputs') opts.githubOutputs = true;
    else if (arg === '--format' && argv[i + 1]) opts.format = argv[++i].toLowerCase();
    else if (arg === '--output' && argv[i + 1]) opts.output = argv[++i];
    else if (arg === '--fail-on' && argv[i + 1]) opts.failOn = argv[++i].toLowerCase();
    else if (!arg.startsWith('-')) opts.paths.push(arg);
  }
  return opts;
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }

  const files = collectYamlFiles(opts.paths);
  if (files.length === 0) {
    console.error('actions-aegis: No workflow YAML files found.');
    process.exit(2);
  }

  const results = [];
  const diffs = [];

  for (const absPath of files) {
    const relPath = path.relative(process.cwd(), absPath).replace(/\\/g, '/');
    const source = fs.readFileSync(absPath, 'utf8');

    if (opts.fix || opts.diff) {
      const hardened = autoHardenWorkflow(source, relPath);
      if (hardened.diff) {
        diffs.push(hardened.diff);
      }
      if (opts.fix && hardened.hardenedYaml !== source) {
        fs.writeFileSync(absPath, hardened.hardenedYaml, 'utf8');
      }
      results.push(opts.fix ? hardened.afterAnalysis : hardened.beforeAnalysis);
    } else {
      results.push(analyzeWorkflow(source, relPath));
    }
  }

  if (opts.githubAnnotations) {
    for (const r of results) {
      for (const f of r.findings) {
        const level = f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning';
        console.log(
          `::${level} file=${f.filePath},line=${f.line},col=${f.column},title=${f.ruleId} (${f.cwe})::${f.title}`,
        );
      }
    }
  }

  let rendered = '';
  if (opts.format === 'sarif') {
    rendered = JSON.stringify(toSarifReport(results, VERSION), null, 2);
  } else if (opts.format === 'json') {
    rendered = JSON.stringify(
      results.map(({ document: _doc, ...rest }) => rest),
      null,
      2,
    );
  } else if (opts.format === 'markdown') {
    rendered = toMarkdownReport(results);
  } else {
    const lines = [];
    for (const r of results) {
      lines.push(`\n[Actions Aegis] ${r.filePath} — Score: ${r.score}/100 (${r.grade}) | Findings: ${r.summary.total}`);
      if (r.findings.length === 0) {
        lines.push('  OK: 0 vulnerabilities detected.');
      } else {
        for (const f of r.findings) {
          lines.push(
            `  L${String(f.line).padEnd(4)} [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId} (${f.cwe}) ${f.title}`,
          );
          if (f.taintPath && f.taintPath.length > 1) {
            lines.push(`         Taint: ${f.taintPath.join(' -> ')}`);
          }
        }
      }
    }
    if (opts.diff && diffs.length > 0) {
      lines.push('\n=== Unified Hardening Diff ===');
      lines.push(diffs.join('\n\n'));
    }
    rendered = lines.join('\n');
  }

  if (opts.output) {
    fs.mkdirSync(path.dirname(path.resolve(opts.output)), { recursive: true });
    fs.writeFileSync(opts.output, rendered, 'utf8');
  }
  if (!opts.output || opts.format === 'text') {
    console.log(rendered);
  }

  if (opts.githubOutputs && process.env.GITHUB_OUTPUT) {
    const totalFindings = results.reduce((s, r) => s + r.summary.total, 0);
    const totalCritical = results.reduce((s, r) => s + r.summary.critical, 0);
    const minScore = Math.min(...results.map((r) => r.score));
    const worstGrade = results.find((r) => r.score === minScore)?.grade ?? 'A+';
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `score=${minScore}\ngrade=${worstGrade}\nfindings-count=${totalFindings}\ncritical-count=${totalCritical}\n`,
      'utf8',
    );
  }

  const threshold = SEVERITY_RANK[opts.failOn] ?? SEVERITY_RANK.high;
  const breached = results.some((r) =>
    r.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold),
  );
  process.exit(breached ? 1 : 0);
}

main();
