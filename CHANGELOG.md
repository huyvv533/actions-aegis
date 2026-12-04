# Changelog

## v1.1.0 (2026-12-04)

- **`AEGIS-015` (`CWE-829`):** Detects unpinned Docker images in job-level `container:` and `services:` blocks lacking an immutable `@sha256:` digest.
- **`AEGIS-016` (`CWE-94`):** Traces direct and multi-hop untrusted `${{ ... }}` expressions interpolated into `actions/github-script` `with.script` blocks (JavaScript code injection).
- **Packaging:** Added top-level `"types"` declaration field in `package.json` and bumped SARIF/CLI tool metadata to `1.1.0`.

## v1.0.0 (2026-12-01)

- Initial release with zero-dependency YAML 1.2 AST, multi-hop taint graph, `AEGIS-001`..`AEGIS-014`, lossless codemod auto-hardener, DAG cost estimator, composite GitHub Action, and interactive Web Studio.
