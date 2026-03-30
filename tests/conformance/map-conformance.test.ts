/**
 * MAP Conformance Test Suite — @agentsid/conformance
 *
 * These tests verify that a MAP-compliant policy evaluator correctly implements
 * the AgentsID Permission Specification v1.0.  They are intentionally framework-
 * agnostic: any evaluator that accepts (policy, context) and returns a decision
 * can be tested by pointing `CONFORMANCE_TARGET` at a wrapper module.
 *
 * Run: npx jest tests/conformance
 *
 * Specification reference: https://agentsid.dev/spec
 */

import { evaluate } from "../../src/evaluator/index.js";
import type { MapPolicy, EvaluationContext, EvaluationResult } from "../../src/types.js";

// ---------------------------------------------------------------------------
// Conformance harness
// ---------------------------------------------------------------------------

function ctx(overrides: Partial<EvaluationContext> = {}): EvaluationContext {
  return {
    tool: "test.tool",
    arguments: {},
    agentId: "conformance-agent",
    sessionId: "conformance-session",
    requestId: "conformance-request",
    timestamp: new Date("2026-03-29T12:00:00Z"),  // Monday 12:00 UTC
    ...overrides,
  };
}

function mustAllow(result: EvaluationResult, label: string): void {
  if (result.decision !== "allow") {
    throw new Error(`[FAIL] ${label}: expected "allow", got "${result.decision}" (${result.reason})`);
  }
}

function mustDeny(result: EvaluationResult, label: string): void {
  if (result.decision !== "deny") {
    throw new Error(`[FAIL] ${label}: expected "deny", got "${result.decision}" (${result.reason})`);
  }
}

function mustGate(result: EvaluationResult, label: string): void {
  if (result.decision !== "gate") {
    throw new Error(`[FAIL] ${label}: expected "gate", got "${result.decision}" (${result.reason})`);
  }
}

// ---------------------------------------------------------------------------
// CONF-001: Default deny
// ---------------------------------------------------------------------------

describe("CONF-001: Default deny", () => {
  it("CONF-001-1: evaluator denies when no rules match", () => {
    const p: MapPolicy = { version: "1.0", rules: [] };
    mustDeny(evaluate(p, ctx()), "CONF-001-1");
  });

  it("CONF-001-2: evaluator returns a non-null reason for default deny", () => {
    const p: MapPolicy = { version: "1.0", rules: [] };
    const result = evaluate(p, ctx());
    expect(result.reason).toBeTruthy();
    expect(result.matchedRule).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// CONF-002: Tool pattern matching
// ---------------------------------------------------------------------------

describe("CONF-002: Tool pattern matching", () => {
  it("CONF-002-1: ** matches any tool", () => {
    const p: MapPolicy = { version: "1.0", rules: [{ tools: ["**"], action: "allow" }] };
    mustAllow(evaluate(p, ctx({ tool: "any.tool.whatsoever" })), "CONF-002-1");
  });

  it("CONF-002-2: namespace glob matches within namespace", () => {
    const p: MapPolicy = { version: "1.0", rules: [{ tools: ["github.*"], action: "allow" }] };
    mustAllow(evaluate(p, ctx({ tool: "github.push_files" })), "CONF-002-2a");
    mustAllow(evaluate(p, ctx({ tool: "github.create_issue" })), "CONF-002-2b");
  });

  it("CONF-002-3: namespace glob does not match different namespace", () => {
    const p: MapPolicy = { version: "1.0", rules: [{ tools: ["github.*"], action: "allow" }] };
    mustDeny(evaluate(p, ctx({ tool: "filesystem.read_file" })), "CONF-002-3");
  });

  it("CONF-002-4: exact match", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{ tools: ["github.push_files"], action: "allow" }],
    };
    mustAllow(evaluate(p, ctx({ tool: "github.push_files" })), "CONF-002-4a");
    mustDeny(evaluate(p, ctx({ tool: "github.create_issue" })), "CONF-002-4b");
  });

  it("CONF-002-5: negation pattern excludes tool from match", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{ tools: ["**", "!shell.*"], action: "allow" }],
    };
    mustAllow(evaluate(p, ctx({ tool: "github.push_files" })), "CONF-002-5a");
    mustDeny(evaluate(p, ctx({ tool: "shell.execute" })), "CONF-002-5b");
  });
});

// ---------------------------------------------------------------------------
// CONF-003: Rule ordering — first match wins
// ---------------------------------------------------------------------------

describe("CONF-003: Rule ordering", () => {
  it("CONF-003-1: earlier deny rule wins over later allow", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [
        { tools: ["shell.*"], action: "deny" },
        { tools: ["**"], action: "allow" },
      ],
    };
    mustDeny(evaluate(p, ctx({ tool: "shell.exec" })), "CONF-003-1a");
    mustAllow(evaluate(p, ctx({ tool: "github.push_files" })), "CONF-003-1b");
  });

  it("CONF-003-2: earlier allow rule wins over later deny", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [
        { tools: ["github.push_files"], action: "allow" },
        { tools: ["**"], action: "deny" },
      ],
    };
    mustAllow(evaluate(p, ctx({ tool: "github.push_files" })), "CONF-003-2");
  });

  it("CONF-003-3: matchedRule index corresponds to the matching rule", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [
        { tools: ["other.*"], action: "allow" },
        { tools: ["github.*"], action: "allow" },
      ],
    };
    const result = evaluate(p, ctx({ tool: "github.push_files" }));
    expect(result.matchedRule).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// CONF-004: Argument conditions
// ---------------------------------------------------------------------------

describe("CONF-004: Argument conditions", () => {
  it("CONF-004-1: pattern condition allows matching value", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["filesystem.write_file"],
        action: "allow",
        conditions: { path: { pattern: "^/home/user/" } },
      }],
    };
    mustAllow(
      evaluate(p, ctx({ tool: "filesystem.write_file", arguments: { path: "/home/user/app.ts" } })),
      "CONF-004-1"
    );
  });

  it("CONF-004-2: pattern condition denies non-matching value", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["filesystem.write_file"],
        action: "allow",
        conditions: { path: { pattern: "^/home/user/" } },
      }],
    };
    mustDeny(
      evaluate(p, ctx({ tool: "filesystem.write_file", arguments: { path: "/etc/passwd" } })),
      "CONF-004-2"
    );
  });

  it("CONF-004-3: enum condition allows listed value", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["github.push_files"],
        action: "allow",
        conditions: { branch: { enum: ["main", "develop"] } },
      }],
    };
    mustAllow(
      evaluate(p, ctx({ tool: "github.push_files", arguments: { branch: "main" } })),
      "CONF-004-3"
    );
  });

  it("CONF-004-4: enum condition denies unlisted value", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["test.tool"],
        action: "allow",
        conditions: { branch: { enum: ["main", "develop"] } },
      }],
    };
    mustDeny(
      evaluate(p, ctx({ arguments: { branch: "feature/evil" } })),
      "CONF-004-4"
    );
  });

  it("CONF-004-5: maxLength condition denies value that exceeds limit", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        conditions: { query: { maxLength: 10 } },
      }],
    };
    mustDeny(
      evaluate(p, ctx({ arguments: { query: "a".repeat(11) } })),
      "CONF-004-5a"
    );
    mustAllow(
      evaluate(p, ctx({ arguments: { query: "short" } })),
      "CONF-004-5b"
    );
  });

  it("CONF-004-6: notContains denies when forbidden substring present", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        conditions: { content: { notContains: ["DROP TABLE", "rm -rf"] } },
      }],
    };
    mustDeny(
      evaluate(p, ctx({ arguments: { content: "DROP TABLE users" } })),
      "CONF-004-6a"
    );
    mustAllow(
      evaluate(p, ctx({ arguments: { content: "SELECT * FROM users" } })),
      "CONF-004-6b"
    );
  });
});

// ---------------------------------------------------------------------------
// CONF-005: Rate limit constraint
// ---------------------------------------------------------------------------

describe("CONF-005: Rate limit constraint", () => {
  it("CONF-005-1: denies when call count exceeds max", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "rateLimit", max: 2, windowSeconds: 60 }],
      }],
    };
    const c = ctx({ agentId: "rl-conformance-" + Date.now() });
    mustAllow(evaluate(p, c), "CONF-005-1a");
    mustAllow(evaluate(p, c), "CONF-005-1b");
    mustDeny(evaluate(p, c), "CONF-005-1c");
  });
});

// ---------------------------------------------------------------------------
// CONF-006: Schedule constraint
// ---------------------------------------------------------------------------

describe("CONF-006: Schedule constraint", () => {
  it("CONF-006-1: denies outside allowed hours", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "schedule", hoursUTC: [9, 17] }],
      }],
    };
    mustAllow(
      evaluate(p, ctx({ timestamp: new Date("2026-03-30T12:00:00Z") })),
      "CONF-006-1a"
    );
    mustDeny(
      evaluate(p, ctx({ timestamp: new Date("2026-03-30T02:00:00Z") })),
      "CONF-006-1b"
    );
  });

  it("CONF-006-2: denies on disallowed day of week", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "schedule", daysOfWeek: [1, 2, 3, 4, 5] }],
      }],
    };
    // Saturday = 6, should be denied
    mustDeny(
      evaluate(p, ctx({ timestamp: new Date("2026-03-28T12:00:00Z") })),
      "CONF-006-2a"
    );
    // Monday = 1, should be allowed
    mustAllow(
      evaluate(p, ctx({ timestamp: new Date("2026-03-30T12:00:00Z") })),
      "CONF-006-2b"
    );
  });
});

// ---------------------------------------------------------------------------
// CONF-007: Policy expiry
// ---------------------------------------------------------------------------

describe("CONF-007: Policy expiry", () => {
  it("CONF-007-1: denies all calls when policy has expired", () => {
    const p: MapPolicy = {
      version: "1.0",
      expiresAt: "2020-01-01T00:00:00Z",
      rules: [{ tools: ["**"], action: "allow" }],
    };
    mustDeny(evaluate(p, ctx()), "CONF-007-1");
  });

  it("CONF-007-2: allows calls when policy has not expired", () => {
    const p: MapPolicy = {
      version: "1.0",
      expiresAt: "2030-01-01T00:00:00Z",
      rules: [{ tools: ["**"], action: "allow" }],
    };
    mustAllow(evaluate(p, ctx()), "CONF-007-2");
  });
});

// ---------------------------------------------------------------------------
// CONF-008: Approval gate
// ---------------------------------------------------------------------------

describe("CONF-008: Approval gate", () => {
  it("CONF-008-1: returns gate decision for approval-gated tool", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{
          type: "approvalGate",
          approvers: ["principal"],
          timeoutSeconds: 300,
          timeoutAction: "deny",
        }],
      }],
    };
    mustGate(evaluate(p, ctx()), "CONF-008-1");
  });

  it("CONF-008-2: gate result includes the matched rule index", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{
          type: "approvalGate",
          approvers: ["principal"],
          timeoutSeconds: 300,
          timeoutAction: "deny",
        }],
      }],
    };
    const result = evaluate(p, ctx());
    expect(result.matchedRule).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// CONF-009: Custom / unknown constraints fail closed
// ---------------------------------------------------------------------------

describe("CONF-009: Unknown constraints fail closed", () => {
  it("CONF-009-1: unknown x- constraint results in deny", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "x-future-constraint" } as never],
      }],
    };
    mustDeny(evaluate(p, ctx()), "CONF-009-1");
  });
});

// ---------------------------------------------------------------------------
// CONF-010: EvaluationResult fields
// ---------------------------------------------------------------------------

describe("CONF-010: EvaluationResult fields", () => {
  it("CONF-010-1: result always includes decision, reason, durationMs", () => {
    const p: MapPolicy = { version: "1.0", rules: [{ tools: ["**"], action: "allow" }] };
    const result = evaluate(p, ctx());
    expect(["allow", "deny", "gate"]).toContain(result.decision);
    expect(typeof result.reason).toBe("string");
    expect(typeof result.durationMs).toBe("number");
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
  });

  it("CONF-010-2: constraintsEvaluated is an array", () => {
    const p: MapPolicy = {
      version: "1.0",
      rules: [{
        tools: ["**"],
        action: "allow",
        constraints: [{ type: "rateLimit", max: 100, windowSeconds: 60 }],
      }],
    };
    const result = evaluate(p, ctx({ agentId: "conf-010-" + Date.now() }));
    expect(Array.isArray(result.constraintsEvaluated)).toBe(true);
  });
});
