# Contributing to Actions Aegis

Contributions, new security rules, SHA registry updates, and parser edge-case fixes are welcome!

## Local Development

```bash
npm install
npm test
npm run build
```

## Rules for Contributors

1. Keep runtime `dependencies` in `package.json` strictly empty (`0` third-party runtime packages).
2. Add comprehensive unit tests under `tests/` for every new `AEGIS-xxx` rule or codemod rewrite, covering both positive detections and negative non-regression cases.
3. Verify idempotency (`autoHardenWorkflow(autoHardenWorkflow(yaml).hardenedYaml).appliedFixes.length === 0`) whenever adding a new auto-fix transform.
4. Dogfood any workflow changes with `node ./bin/actions-aegis.mjs scan .github/workflows --fail-on low`.
