import { AuditReport } from "./audit";

type OutputFormat = "json" | "text" | "markdown";

export class Reporter {
  format(report: AuditReport, format: OutputFormat): string {
    switch (format) {
      case "json":
        return this.toJSON(report);
      case "text":
        return this.toText(report);
      case "markdown":
        return this.toMarkdown(report);
    }
  }

  private toJSON(report: AuditReport): string {
    return JSON.stringify(report, null, 2);
  }

  private toText(report: AuditReport): string {
    const lines: string[] = [];
    const { summary } = report;

    lines.push("=== GitHub Actions Security Audit ===");
    lines.push(`Total findings: ${summary.total}`);
    lines.push(`  Critical: ${summary.critical}`);
    lines.push(`  High:     ${summary.high}`);
    lines.push(`  Medium:   ${summary.medium}`);
    lines.push(`  Low:      ${summary.low}`);
    lines.push("");

    for (const result of report.results) {
      lines.push(`--- ${result.file} ---`);
      for (const finding of result.findings) {
        lines.push(`  [${finding.severity.toUpperCase()}] ${finding.rule}`);
        lines.push(`    ${finding.message}`);
        lines.push(`    Fix: ${finding.suggestion}`);
        lines.push("");
      }
    }

    return lines.join("\n");
  }

  private toMarkdown(report: AuditReport): string {
    const lines: string[] = [];
    const { summary } = report;

    lines.push("# GitHub Actions Security Audit\n");
    lines.push(`| Severity | Count |`);
    lines.push(`|----------|-------|`);
    lines.push(`| Critical | ${summary.critical} |`);
    lines.push(`| High | ${summary.high} |`);
    lines.push(`| Medium | ${summary.medium} |`);
    lines.push(`| Low | ${summary.low} |`);
    lines.push(`| **Total** | **${summary.total}** |`);
    lines.push("");

    for (const result of report.results) {
      lines.push(`## ${result.file}\n`);
      for (const finding of result.findings) {
        lines.push(`### \`${finding.severity.toUpperCase()}\` — ${finding.rule}\n`);
        lines.push(`${finding.message}\n`);
        lines.push("**Fix:**\n");
        lines.push("```yaml");
        lines.push(finding.suggestion);
        lines.push("```\n");
      }
    }

    return lines.join("\n");
  }
}
