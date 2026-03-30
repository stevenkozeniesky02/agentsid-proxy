import { evaluate } from "../../src/evaluator/index.js";
import type { MapPolicy, EvaluationContext } from "../../src/types.js";

function makeCtx(overrides: Partial<EvaluationContext> = {}): EvaluationContext {
  return {
    tool: "github.push_files",
    arguments: { owner: "myorg", repo: "myrepo", branch: "main" },
    agentId: "agent_test",
    sessionId: "session_test",
    requestId: "req_test",
    timestamp: new Date("2026-03-29T12:00:00Z"),
    ...overrides,
  };
}

const DENY_ALL: MapPolicy = { version: "1.0", rules: [] };

const ALLOW_ALL: MapPolicy = {
  version: "1.0",
  rules: [{ tools: ["**"], action: "allow" }],
};

describe("evaluator — deny-first default", () => {
  it("denies all tool calls when policy has no rules", () => {
    const result = evaluate(DENY_ALL, makeCtx());
    expect(result.decision).toBe("deny");
    expect(result.matchedRule).toBeNull();
    expect(result.reason).toMatch(/default deny/);
  });

  it("allows when a matching allow rule exists", () => {
    const result = evaluate(ALLOW_ALL, makeCtx());
    expect(result.decision).toBe("allow");
    expect(result.matchedRule).toBe(0);
  });
});

describe("evaluator — tool pattern matching", () => {
  const policy: MapPolicy = {
    version: "1.0",
    rules: [
      { tools: ["github.*"], action: "allow" },
    ],
  };

  it("matches namespace glob", () => {
    expect(evaluate(policy, makeCtx({ tool: "github.push_files" })).decision).toBe("allow");
    expect(evaluate(policy, makeCtx({ tool: "github.create_issue" })).decision).toBe("allow");
  });

  it("does not match different namespace", () => {
    expect(evaluate(policy, makeCtx({ tool: "filesystem.write_file" })).decision).toBe("deny");
  });

  it("exact match takes precedence", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [
        { tools: ["github.push_files"], action: "deny" },
        { tools: ["github.*"], action: "allow" },
      ],
    };
    expect(evaluate(p, makeCtx({ tool: "github.push_files" })).decision).toBe("deny");
    expect(evaluate(p, makeCtx({ tool: "github.create_issue" })).decision).toBe("allow");
  });

  it("negation pattern skips rule", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [
        { tools: ["**", "!shell.*"], action: "allow" },
      ],
    };
    expect(evaluate(p, makeCtx({ tool: "github.push_files" })).decision).toBe("allow");
    expect(evaluate(p, makeCtx({ tool: "shell.execute" })).decision).toBe("deny");
  });

  it("** matches any tool", () => {
    expect(evaluate(ALLOW_ALL, makeCtx({ tool: "anything.at.all" })).decision).toBe("allow");
  });
});

describe("evaluator — short circuit on deny", () => {
  it("deny rule stops evaluation even if later allow rule would match", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [
        { tools: ["shell.*"], action: "deny" },
        { tools: ["**"], action: "allow" },
      ],
    };
    expect(evaluate(p, makeCtx({ tool: "shell.exec" })).decision).toBe("deny");
    expect(evaluate(p, makeCtx({ tool: "github.push_files" })).decision).toBe("allow");
  });
});

describe("evaluator — conditions", () => {
  const policy: MapPolicy = {
    version: "1.0",
    rules: [
      {
        tools: ["filesystem.write_file"],
        action: "allow",
        conditions: {
          path: { pattern: "^/home/user/projects/" },
        },
      },
    ],
  };

  it("allows when condition passes", () => {
    const result = evaluate(policy, makeCtx({
      tool: "filesystem.write_file",
      arguments: { path: "/home/user/projects/app.ts" },
    }));
    expect(result.decision).toBe("allow");
  });

  it("denies when condition fails (path traversal attempt)", () => {
    const result = evaluate(policy, makeCtx({
      tool: "filesystem.write_file",
      arguments: { path: "/etc/crontab" },
    }));
    expect(result.decision).toBe("deny");
  });

  it("denies on enum mismatch", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["github.push_files"],
        action: "allow",
        conditions: { branch: { enum: ["main", "develop"] } },
      }],
    };
    expect(evaluate(p, makeCtx({ arguments: { branch: "main" } })).decision).toBe("allow");
    expect(evaluate(p, makeCtx({ arguments: { branch: "attacker/evil" } })).decision).toBe("deny");
  });

  it("denies on maxLength exceeded", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        conditions: { query: { maxLength: 100 } },
      }],
    };
    expect(evaluate(p, makeCtx({ arguments: { query: "a".repeat(101) } })).decision).toBe("deny");
    expect(evaluate(p, makeCtx({ arguments: { query: "short" } })).decision).toBe("allow");
  });

  it("denies on notContains violation", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        conditions: { content: { notContains: ["DROP TABLE", "rm -rf"] } },
      }],
    };
    expect(evaluate(p, makeCtx({ arguments: { content: "DROP TABLE users" } })).decision).toBe("deny");
    expect(evaluate(p, makeCtx({ arguments: { content: "SELECT * FROM users" } })).decision).toBe("allow");
  });
});

describe("evaluator — rate limit constraint", () => {
  it("allows calls within limit", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "rateLimit", max: 3, windowSeconds: 60 }],
      }],
    };
    const ctx = makeCtx({ agentId: "rl-test-agent-" + Date.now() });
    expect(evaluate(p, ctx).decision).toBe("allow");
    expect(evaluate(p, ctx).decision).toBe("allow");
    expect(evaluate(p, ctx).decision).toBe("allow");
    expect(evaluate(p, ctx).decision).toBe("deny");
  });
});

describe("evaluator — schedule constraint", () => {
  it("denies outside allowed hours", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "schedule", hoursUTC: [9, 17] }],
      }],
    };
    const inHours = makeCtx({ timestamp: new Date("2026-03-30T12:00:00Z") }); // 12:00 UTC
    const outHours = makeCtx({ timestamp: new Date("2026-03-30T02:00:00Z") }); // 02:00 UTC
    expect(evaluate(p, inHours).decision).toBe("allow");
    expect(evaluate(p, outHours).decision).toBe("deny");
  });

  it("denies on wrong day of week", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "schedule", daysOfWeek: [1, 2, 3, 4, 5] }],
      }],
    };
    // 2026-03-28 is a Saturday (day 6 ISO = skip)
    const saturday = makeCtx({ timestamp: new Date("2026-03-28T12:00:00Z") });
    // 2026-03-30 is a Monday (day 1 ISO = allow)
    const monday = makeCtx({ timestamp: new Date("2026-03-30T12:00:00Z") });
    expect(evaluate(p, saturday).decision).toBe("deny");
    expect(evaluate(p, monday).decision).toBe("allow");
  });
});

describe("evaluator — policy expiry", () => {
  it("denies all calls when policy has expired", () => {
    const p: MapPolicy = {
      version: "1.0",
      expiresAt: "2020-01-01T00:00:00Z",
      rules: [{ tools: ["**"], action: "allow" }],
    };
    expect(evaluate(p, makeCtx()).decision).toBe("deny");
  });

  it("allows when policy has not expired", () => {
    const p: MapPolicy = {
      version: "1.0",
      expiresAt: "2030-01-01T00:00:00Z",
      rules: [{ tools: ["**"], action: "allow" }],
    };
    expect(evaluate(p, makeCtx()).decision).toBe("allow");
  });
});

describe("evaluator — approval gate", () => {
  it("returns gate decision for approval-gated tools", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["github.push_files"],
        action: "allow",
        constraints: [{
          type: "approvalGate",
          approvers: ["principal"],
          timeoutSeconds: 300,
          timeoutAction: "deny",
        }],
      }],
    };
    const result = evaluate(p, makeCtx());
    expect(result.decision).toBe("gate");
    expect(result.matchedRule).toBe(0);
  });
});

describe("evaluator — custom constraint fail closed", () => {
  it("denies unknown x- constraints", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "x-unknown-constraint" } as never],
      }],
    };
    expect(evaluate(p, makeCtx()).decision).toBe("deny");
  });
});
