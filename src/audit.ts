import * as fs from "fs";
import * as yaml from "js-yaml";
import * as path from "path";
import { glob } from "glob";
import { AuditRule, AuditFinding, Severity } from "./rules/types";
import { checkUnpinnedActions } from "./rules/unpinned-actions";
import { checkExcessivePermissions } from "./rules/excessive-permissions";
import { checkSecretExposure } from "./rules/secret-exposure";

export interface AuditResult {
  file: string;
  findings: AuditFinding[];
}

export interface AuditReport {
  results: AuditResult[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

export class AuditEngine {
  private rules: AuditRule[];

  constructor() {
    this.rules = [
      checkUnpinnedActions,
      checkExcessivePermissions,
      checkSecretExposure,
    ];
  }

  async auditDirectory(dir: string): Promise<AuditReport> {
    const pattern = path.join(dir, "**", ".github", "workflows", "*.{yml,yaml}");
    const files = await glob(pattern);
    const results: AuditResult[] = [];

    for (const file of files) {
      const findings = await this.auditFile(file);
      if (findings.length > 0) {
        results.push({ file, findings });
      }
    }

    return this.buildReport(results);
  }

  async auditFile(filePath: string): Promise<AuditFinding[]> {
    const content = fs.readFileSync(filePath, "utf8");
    const workflow = yaml.load(content) as Record<string, unknown>;

    if (!workflow || typeof workflow !== "object") {
      return [];
    }

    const findings: AuditFinding[] = [];
    for (const rule of this.rules) {
      const ruleFindings = rule.check(workflow, filePath);
      findings.push(...ruleFindings);
    }

    return findings;
  }

  private buildReport(results: AuditResult[]): AuditReport {
    const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };

    for (const result of results) {
      for (const finding of result.findings) {
        summary.total++;
        summary[finding.severity]++;
      }
    }

    return { results, summary };
  }
}
