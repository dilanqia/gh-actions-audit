import { AuditEngine } from "../src/audit";

describe("AuditEngine", () => {
  const engine = new AuditEngine();

  test("detects unpinned actions", async () => {
    const workflow = {
      name: "CI",
      on: "push",
      jobs: {
        build: {
          "runs-on": "ubuntu-latest",
          steps: [
            { uses: "actions/checkout@v3", name: "Checkout" },
            { uses: "actions/setup-node@v3", name: "Setup Node" },
          ],
        },
      },
    };

    const findings = engine["rules"][0].check(workflow as any, "test.yml");
    expect(findings.length).toBe(2);
    expect(findings[0].severity).toBe("high");
  });

  test("passes for pinned actions", async () => {
    const workflow = {
      name: "CI",
      on: "push",
      jobs: {
        build: {
          "runs-on": "ubuntu-latest",
          steps: [
            {
              uses: "actions/checkout@abc123def456abc123def456abc123def456abc1",
              name: "Checkout",
            },
          ],
        },
      },
    };

    const findings = engine["rules"][0].check(workflow as any, "test.yml");
    expect(findings.length).toBe(0);
  });

  test("detects write-all permissions", () => {
    const workflow = {
      name: "CI",
      on: "push",
      permissions: "write-all",
      jobs: { build: { steps: [] } },
    };

    const findings = engine["rules"][1].check(workflow as any, "test.yml");
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings[0].severity).toBe("critical");
  });

  test("detects missing permissions", () => {
    const workflow = {
      name: "CI",
      on: "push",
      jobs: { build: { steps: [] } },
    };

    const findings = engine["rules"][1].check(workflow as any, "test.yml");
    expect(findings.some((f) => f.message.includes("no explicit permissions"))).toBe(
      true
    );
  });

  test("detects secret exposure with user context", () => {
    const workflow = {
      name: "CI",
      on: "issue_comment",
      jobs: {
        build: {
          steps: [
            {
              run: 'echo "${{ secrets.MY_TOKEN }} ${{ github.event.comment.body }}"',
            },
          ],
        },
      },
    };

    const findings = engine["rules"][2].check(workflow as any, "test.yml");
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings[0].severity).toBe("critical");
  });
});
