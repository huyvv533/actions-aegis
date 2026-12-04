# Actions Aegis

[![CI & Deploy Pages](https://github.com/huyvv533/actions-aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/huyvv533/actions-aegis/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Runtime%20Dependencies-0-0284C7?style=flat-square)](#)
[![Interactive Studio](https://img.shields.io/badge/Live%20Studio-huyvv533.github.io%2Factions--aegis-F59E0B?style=flat-square)](https://huyvv533.github.io/actions-aegis/)

**Actions Aegis** is a zero-dependency **GitHub Actions & CI/CD Supply-Chain Security Compiler**, multi-hop `${{ }}` taint-flow analyzer, lossless auto-hardening codemod engine, DAG runner cost estimator, OASIS SARIF `2.1.0` reporter, and reusable GitHub Action.

**[Open Interactive Web Studio ↗](https://huyvv533.github.io/actions-aegis/)** *(100% client-side in your browser — no YAML leaves your device)*

---

## Why Actions Aegis?

Recent CI/CD supply-chain compromises (such as `tj-actions/changed-files`, `pull_request_target` *Pwn Requests*, and `$GITHUB_OUTPUT` / `$GITHUB_ENV` injection chains) exploit blind spots across YAML workflows, action version tags, and token scopes.

Actions Aegis compiles workflow YAML into a source-mapped **Workflow IR**, traces untrusted payloads across multiple steps and jobs, emits exact line/column findings (`SARIF 2.1.0`, GitHub Annotations, Markdown summaries), and applies **idempotent, comment-preserving auto-hardening patches** in one command.

```mermaid
flowchart LR
    YAML["Workflow YAML (.github/workflows/*.yml)"] --> AST["Zero-Dep YAML 1.2 AST + Line Spans"]
    AST --> IR["Workflow IR (Triggers, Permissions, Jobs, Steps, Outputs)"]
    IR --> Taint["Multi-Hop ${{ }} Taint Engine (Direct -> GITHUB_OUTPUT -> needs.*.outputs)"]
    IR --> Rules["16 Rules (AEGIS-001..AEGIS-016) + Weighted Score (0-100)"]
    Taint --> Rules
    Rules --> Fixer["Lossless Codemod Auto-Hardener + Unified Diff"]
    Rules --> Reporters["CLI / SARIF 2.1.0 / GitHub Step Summary / DAG Cost SVG"]
```

---

## Security Rule Coverage (`AEGIS-001` .. `AEGIS-016`)

| Rule ID | Severity | CWE | OWASP CI/CD | Detection | Auto-Fix |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `AEGIS-001` | Critical | CWE-94 | CICD-SEC-01 | `pull_request_target` / `workflow_run` checking out untrusted PR head (`head.sha`, `head.ref`, `head_ref`) | Manual |
| `AEGIS-002` | Critical | CWE-78 | CICD-SEC-03 | Direct & multi-hop untrusted `${{ ... }}` interpolation inside `run:` (`$GITHUB_OUTPUT`, `needs.*.outputs`) | **Yes** |
| `AEGIS-003` | High | CWE-829 | CICD-SEC-08 | Unpinned `uses: owner/repo@tag` instead of 40-char commit SHA (`tj-actions`-style tag hijacking defense) | **Yes** |
| `AEGIS-004` | High / Med | CWE-250 | CICD-SEC-02 | Missing top-level `permissions:`, `write-all`, or un-scoped top-level write scopes across multi-job workflows | **Yes** |
| `AEGIS-005` | Critical | CWE-494 | CICD-SEC-08 | Privileged `workflow_run` executing scripts after downloading untrusted PR artifacts | Manual |
| `AEGIS-006` | Crit / High | CWE-74 | CICD-SEC-03 | Dynamic or untrusted `$GITHUB_ENV` / `$GITHUB_PATH` writes without randomized heredoc delimiters | Manual |
| `AEGIS-007` | Medium | CWE-522 | CICD-SEC-06 | `actions/checkout` persisting `GITHUB_TOKEN` inside `.git/config` (`persist-credentials: false` missing) | **Yes** |
| `AEGIS-008` | High | CWE-829 | CICD-SEC-08 | Unverified `curl \| bash` / `wget \| sh` remote execution or unpinned `docker://` tag without `@sha256:` | Manual |
| `AEGIS-009` | Crit / Med | CWE-200 | CICD-SEC-06 | Bulk `toJSON(secrets)` dumps or direct `${{ secrets.* }}` shell interpolation | Manual |
| `AEGIS-010` | Low | CWE-400 | CICD-SEC-10 | Job missing `timeout-minutes` (risking 360-minute hung-runner bills) | **Yes** |
| `AEGIS-011` | Low | CWE-400 | CICD-SEC-10 | `push` / `pull_request` workflow lacking `concurrency` with `cancel-in-progress: true` | Manual |
| `AEGIS-012` | Critical | CWE-269 | CICD-SEC-01 | `self-hosted` runner exposed to untrusted public triggers (`pull_request`, `issue_comment`, etc.) | Manual |
| `AEGIS-013` | High | CWE-841 | CICD-SEC-01 | Circular `needs:` dependency cycle or reference to an undefined job ID | Manual |
| `AEGIS-014` | High / Med | CWE-284 | CICD-SEC-06 | OIDC `id-token: write` enabled on pull requests or without a protected `environment:` | Manual |
| `AEGIS-015` | High | CWE-829 | CICD-SEC-08 | Job `container:` or `services:` Docker image unpinned without immutable `@sha256:` digest | Manual |
| `AEGIS-016` | Critical | CWE-94 | CICD-SEC-03 | Direct or multi-hop untrusted `${{ ... }}` expression interpolated into `actions/github-script` `with.script` | Manual |

---

## Use as a Reusable GitHub Action (`v1.1.0`)

Add **Actions Aegis** directly to any repository workflow (zero npm install step required — precompiled ESM bundle runs in under 100 ms):

```yaml
- name: Audit GitHub Actions Security
  uses: huyvv533/actions-aegis@v1.1.0
  with:
    path: '.github/workflows'
    fail-on: 'high'
    sarif-output: 'actions-aegis.sarif'
    summary: 'true'
```

Upload the generated `actions-aegis.sarif` to GitHub Code Scanning using `github/codeql-action/upload-sarif`.

---

## CLI Usage

```bash
# Audit all workflows under .github/workflows
npx actions-aegis scan

# Preview unified hardening diff without modifying files
npx actions-aegis scan .github/workflows/ci.yml --diff

# Apply lossless auto-hardening fixes in-place (SHA pinning, persist-credentials, permissions, env wrapping, timeouts)
npx actions-aegis scan .github/workflows/ci.yml --fix

# Export OASIS SARIF 2.1.0 or Markdown summary
npx actions-aegis scan --format sarif --output aegis.sarif --fail-on critical
npx actions-aegis scan --format markdown
```

---

## Programmatic TypeScript SDK (`0` Runtime Dependencies)

```ts
import {
  analyzeWorkflow,
  autoHardenWorkflow,
  analyzeWorkflowDag,
  toSarifReport,
} from 'actions-aegis';

const audit = analyzeWorkflow(yamlSource, '.github/workflows/ci.yml');
console.log(audit.score, audit.grade, audit.findings);

const hardened = autoHardenWorkflow(yamlSource, '.github/workflows/ci.yml');
console.log(hardened.diff);
console.log(hardened.afterAnalysis.score);

const dag = analyzeWorkflowDag(audit.document, audit.findings);
console.log(dag.monthlyEstimate300RunsUsd, dag.mermaidDiagram);

const sarif = toSarifReport(audit);
```

---

## Self-Dogfooding & Verification

`actions-aegis` audits its own [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) on every commit using `--fail-on low --github-annotations` and maintains a **100/100 (`A+`)** security rating across Node 20 and Node 22.

```bash
npm install
npm test
npm run build
```

## License

[MIT](./LICENSE) © 2026 Vu Van Huy (`@huyvv533`)
