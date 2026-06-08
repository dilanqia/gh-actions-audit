import { AuditRule, AuditFinding, Severity } from "./types";

/**
 * Checks for GitHub Actions using unpinned tags (should use SHA for reproducibility).
 * Using @v3 or @main instead of a commit SHA is a supply chain risk.
 */
export const checkUnpinnedActions: AuditRule = {
  name: "unpinned-actions",
  description: "Detects actions using tags instead of commit SHAs",
  check(workflow: Record<string, unknown>, filePath: string): AuditFinding[] {
    const findings: AuditFinding[] = [];
    const jobs = workflow.jobs as Record<string, unknown> | undefined;

    if (!jobs) return findings;

    for (const [jobName, jobDef] of Object.entries(jobs)) {
      const job = jobDef as Record<string, unknown>;
      const steps = job.steps as Array<Record<string, unknown>> | undefined;

      if (!steps) continue;

      for (const step of steps) {
        const uses = step.uses as string | undefined;
        if (!uses) continue;

        // Check if action is pinned to a SHA (40-char hex)
        const shaPattern = /^[a-zA-Z0-9-]+\/[a-zA-Z0-9-]+@[a-f0-9]{40}$/;
        if (!shaPattern.test(uses)) {
          findings.push({
            rule: "unpinned-actions",
            severity: Severity.HIGH,
            message: `Action \`${uses}\` is not pinned to a commit SHA`,
            file: filePath,
            suggestion:
              "Pin to a full commit SHA for supply chain security:\n" +
              `  uses: ${uses.split("@")[0]}@<commit-sha>`,
          });
        }
      }
    }

    return findings;
  },
};
