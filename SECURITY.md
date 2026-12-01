# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

If you discover a false negative in a security rule, a parser bypass, or an unsafe auto-hardening rewrite in **Actions Aegis**, please open a private GitHub Security Advisory on `huyvv533/actions-aegis` or email the maintainer privately instead of filing a public exploit issue.

Please include:
- A minimal `.yml` workflow reproduction snippet
- Expected rule trigger (`AEGIS-001`..`AEGIS-014`) or codemod output vs actual output
- Actions Aegis version (`actions-aegis --version`)
