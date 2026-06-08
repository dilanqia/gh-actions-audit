import { AuditRule, AuditFinding, Severity } from "./types";

/**
 * Checks for workflows with overly broad permissions.
 * write-all or missing permissions block grants excessive access.
 */
export const checkExcessivePermissions: AuditRule = {
  name: "excessive-permissions",
  description: "Detects workflows with overly broad permissions",
  check(workflow: Record<string, unknown>, filePath: string): AuditFinding[] {
    const findings: AuditFinding[] = [];
    const permissions = workflow.permissions;

    // Top-level write-all is dangerous
    if (permissions === "write-all") {
      findings.push({
        rule: "excessive-permissions",
        severity: Severity.CRITICAL,
        message: "Workflow uses `permissions: write-all` — grants write access to all scopes",
        file: filePath,
        suggestion:
          "Use least-privilege permissions:\n" +
          "  permissions:\n" +
          "    contents: read\n" +
          "    issues: write\n" +
          "    # only grant what's needed",
      });
    }

    // No permissions block at all
    if (permissions === undefined) {
      findings.push({
        rule: "excessive-permissions",
        severity: Severity.MEDIUM,
        message: "Workflow has no explicit permissions block",
        file: filePath,
        suggestion:
          "Add explicit permissions to follow least-privilege:\n" +
          "  permissions:\n" +
          "    contents: read",
      });
    }

    // Check for overly broad write permissions
    if (permissions && typeof permissions === "object") {
      const perms = permissions as Record<string, string>;
      if (perms.contents === "write" && perms.packages !== "write") {
        findings.push({
          rule: "excessive-permissions",
          severity: Severity.LOW,
          message: "Workflow has `contents: write` — consider if this is necessary",
          file: filePath,
          suggestion: "Restrict to `contents: read` unless pushing commits is required",
        });
      }
    }

    return findings;
  },
};
