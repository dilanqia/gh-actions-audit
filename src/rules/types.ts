export enum Severity {
  CRITICAL = "critical",
  HIGH = "high",
  MEDIUM = "medium",
  LOW = "low",
}

export interface AuditFinding {
  rule: string;
  severity: Severity;
  message: string;
  file: string;
  line?: number;
  suggestion: string;
}

export interface AuditRule {
  name: string;
  description: string;
  check: (workflow: Record<string, unknown>, filePath: string) => AuditFinding[];
}
