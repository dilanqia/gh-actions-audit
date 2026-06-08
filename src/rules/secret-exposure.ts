import { AuditRule, AuditFinding, Severity } from "./types";

const SECRET_PATTERNS = [
  { pattern: /\$\{\{\s*secrets\.\w+\s*\}\}/g, name: "secret interpolation" },
  { pattern: /(?:password|token|key|secret)\s*[:=]\s*['"]?\$\{\{/gi, name: "potential secret leak" },
];

const RISKY_CONTEXTS = [
  "github.event.issue.title",
  "github.event.issue.body",
  "github.event.pull_request.title",
  "github.event.pull_request.body",
  "github.event.comment.body",
  "github.event.review.body",
  "github.event.discussion.title",
  "github.event.discussion.body",
];

/**
 * Checks for potential secret exposure through workflow injection vulnerabilities.
 * Secrets used in run steps with user-controlled context can lead to exfiltration.
 */
export const checkSecretExposure: AuditRule = {
  name: "secret-exposure",
  description: "Detects potential secret exposure via injection vulnerabilities",
  check(workflow: Record<string, unknown>, filePath: string): AuditFinding[] {
    const findings: AuditFinding[] = [];
    const jobs = workflow.jobs as Record<string, unknown> | undefined;

    if (!jobs) return findings;

    for (const [jobName, jobDef] of Object.entries(jobs)) {
      const job = jobDef as Record<string, unknown>;
      const steps = job.steps as Array<Record<string, unknown>> | undefined;
      if (!steps) continue;

      for (let i = 0; i < steps.length; i++) {
        const step = steps[i];
        const run = step.run as string | undefined;
        if (!run) continue;

        // Check for secrets used alongside user-controlled context
        const usesSecrets = /\$\{\{\s*secrets\./.test(run);
        const usesUserContext = RISKY_CONTEXTS.some((ctx) => run.includes(ctx));

        if (usesSecrets && usesUserContext) {
          findings.push({
            rule: "secret-exposure",
            severity: Severity.CRITICAL,
            message: `Step ${i + 1} in job \`${jobName}\` uses secrets alongside user-controlled context — potential injection`,
            file: filePath,
            suggestion:
              "Avoid using secrets in steps that process user input.\n" +
              "Use environment variables or intermediate steps to isolate secrets.",
          });
        }

        // Check for secrets echoed to stdout
        if (/echo.*\$\{\{\s*secrets\./i.test(run)) {
          findings.push({
            rule: "secret-exposure",
            severity: Severity.HIGH,
            message: `Step ${i + 1} in job \`${jobName}\` may echo secrets to stdout`,
            file: filePath,
            suggestion: "Never echo secrets. Use masked environment variables instead.",
          });
        }
      }
    }

    return findings;
  },
};
