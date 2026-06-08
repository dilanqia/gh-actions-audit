#!/usr/bin/env node

import { Command } from "commander";
import { AuditEngine } from "./audit";
import { Reporter } from "./report";

const program = new Command();

program
  .name("gh-actions-audit")
  .description("Audit GitHub Actions workflows for security issues")
  .version("0.1.0");

program
  .argument("[directory]", "Directory to scan", ".")
  .option("-f, --format <format>", "Output format: json, text, markdown", "text")
  .option("-o, --output <file>", "Write output to file")
  .action(async (directory: string, options: { format: string; output?: string }) => {
    const engine = new AuditEngine();
    const reporter = new Reporter();

    try {
      const report = await engine.auditDirectory(directory);

      const output = reporter.format(
        report,
        options.format as "json" | "text" | "markdown"
      );

      if (options.output) {
        const fs = await import("fs");
        fs.writeFileSync(options.output, output);
        console.log(`Report written to ${options.output}`);
      } else {
        console.log(output);
      }

      // Exit with error if critical findings
      if (report.summary.critical > 0) {
        process.exit(1);
      }
    } catch (err) {
      console.error("Audit failed:", err);
      process.exit(2);
    }
  });

program.parse();
