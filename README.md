# gh-actions-audit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3-blue.svg)](https://www.typescriptlang.org/)

Audit GitHub Actions workflows for security issues, unpinned actions, excessive permissions, and potential secret exposure.

## Features

- 📌 **Unpinned Actions** — detects actions using tags instead of commit SHAs (supply chain risk)
- 🔐 **Excessive Permissions** — finds `write-all` or missing permissions blocks
- 🕵️ **Secret Exposure** — detects secrets used alongside user-controlled context (injection risk)
- 📊 **Multiple Formats** — output as text, JSON, or Markdown
- 🚪 **CI-friendly** — exits with code 1 on critical findings

## Installation

```bash
npm install -g gh-actions-audit
```

Or from source:

```bash
git clone https://github.com/dilanqia/gh-actions-audit.git
cd gh-actions-audit
npm install && npm run build
```

## Usage

### Scan current directory

```bash
gh-actions-audit .
```

### Scan specific directory with markdown output

```bash
gh-actions-audit ./my-project --format markdown --output report.md
```

### JSON output for CI pipelines

```bash
gh-actions-audit . --format json | jq '.summary'
```

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| `unpinned-actions` | HIGH | Actions not pinned to commit SHAs |
| `excessive-permissions` | CRITICAL/MEDIUM | `write-all` or missing permissions |
| `secret-exposure` | CRITICAL/HIGH | Secrets used with user-controlled context |

## CI Integration

```yaml
# .github/workflows/security.yml
name: Security Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abc123...
      - run: npx gh-actions-audit . --format text
```

## API Usage

```typescript
import { AuditEngine } from "gh-actions-audit";

const engine = new AuditEngine();
const report = await engine.auditDirectory("./my-project");
console.log(report.summary);
```

## Contributing

Contributions welcome! Please open an issue or PR.

## License

[MIT](LICENSE)

<!-- history: 2026-06-03 -->

<!-- history: 2026-06-07 -->
