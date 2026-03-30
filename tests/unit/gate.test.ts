import { jest } from "@jest/globals";
import {
  createGate,
  resolveGate,
  getGate,
  getGateDecision,
  buildGateResponse,
} from "../../src/gate/index.js";
import type { EvaluationContext, ApprovalGateConstraint } from "../../src/types.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

function makeConstraint(overrides: Partial<ApprovalGateConstraint> = {}): ApprovalGateConstraint {
  return {
    type: "approvalGate",
    approvers: ["principal"],
    timeoutSeconds: 300,
    timeoutAction: "deny",
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// createGate
// ---------------------------------------------------------------------------

describe("createGate", () => {
  it("creates a gate with status pending", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    expect(gate.status).toBe("pending");
  });

  it("assigns a unique gateId", () => {
    const g1 = createGate(makeCtx(), makeConstraint());
    const g2 = createGate(makeCtx(), makeConstraint());
    expect(g1.gateId).not.toBe(g2.gateId);
  });

  it("stores tool and arguments from context", () => {
    const ctx = makeCtx({ tool: "filesystem.write_file", arguments: { path: "/tmp/test.txt" } });
    const gate = createGate(ctx, makeConstraint());
    expect(gate.tool).toBe("filesystem.write_file");
    expect((gate.arguments as Record<string, unknown>)["path"]).toBe("/tmp/test.txt");
  });

  it("stores the constraint on the gate", () => {
    const constraint = makeConstraint({ timeoutSeconds: 60, approvers: ["admin", "lead"] });
    const gate = createGate(makeCtx(), constraint);
    expect(gate.constraint.timeoutSeconds).toBe(60);
    expect(gate.constraint.approvers).toEqual(["admin", "lead"]);
  });

  it("is retrievable via getGate", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    const retrieved = getGate(gate.gateId);
    expect(retrieved).not.toBeNull();
    expect(retrieved!.gateId).toBe(gate.gateId);
  });
});

// ---------------------------------------------------------------------------
// resolveGate
// ---------------------------------------------------------------------------

describe("resolveGate", () => {
  it("approves a pending gate", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    const resolved = resolveGate(gate.gateId, "approved", "admin@example.com");
    expect(resolved).not.toBeNull();
    expect(resolved!.status).toBe("approved");
    expect(resolved!.resolvedBy).toBe("admin@example.com");
    expect(resolved!.resolvedAt).toBeInstanceOf(Date);
  });

  it("denies a pending gate", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    const resolved = resolveGate(gate.gateId, "denied", "admin@example.com");
    expect(resolved).not.toBeNull();
    expect(resolved!.status).toBe("denied");
  });

  it("returns null for unknown gate ID", () => {
    const result = resolveGate("non-existent-gate-id", "approved", "admin");
    expect(result).toBeNull();
  });

  it("returns null for already-resolved gate", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    resolveGate(gate.gateId, "approved", "admin");
    // Second resolution should return null
    const second = resolveGate(gate.gateId, "denied", "admin");
    expect(second).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// getGateDecision
// ---------------------------------------------------------------------------

describe("getGateDecision", () => {
  it("returns pending for an unresolved gate", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    expect(getGateDecision(gate.gateId)).toBe("pending");
  });

  it("returns approved after approval", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    resolveGate(gate.gateId, "approved", "admin");
    expect(getGateDecision(gate.gateId)).toBe("approved");
  });

  it("returns denied after denial", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    resolveGate(gate.gateId, "denied", "admin");
    expect(getGateDecision(gate.gateId)).toBe("denied");
  });

  it("returns null for unknown gate ID", () => {
    expect(getGateDecision("no-such-gate")).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// buildGateResponse — non-blocking MCP response
// ---------------------------------------------------------------------------

describe("buildGateResponse", () => {
  it("returns a content array with text", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    const response = buildGateResponse(gate);
    const items = response["content"] as Array<Record<string, unknown>>;
    expect(Array.isArray(items)).toBe(true);
    const content = items[0]!;
    expect(content["type"]).toBe("text");
    expect(typeof content["text"]).toBe("string");
  });

  it("includes the gate ID in the response text", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    const response = buildGateResponse(gate);
    const content = (response["content"] as Array<Record<string, unknown>>)[0]!;
    expect((content["text"] as string)).toContain(gate.gateId);
  });

  it("includes the tool name in the response text", () => {
    const gate = createGate(makeCtx({ tool: "shell.execute" }), makeConstraint());
    const response = buildGateResponse(gate);
    const content = (response["content"] as Array<Record<string, unknown>>)[0]!;
    expect((content["text"] as string)).toContain("shell.execute");
  });

  it("includes _map metadata with gate ID and status", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    const response = buildGateResponse(gate);
    const meta = response["_map"] as Record<string, unknown>;
    expect(meta["gateId"]).toBe(gate.gateId);
    expect(meta["status"]).toBe("pending");
    expect(meta["timeoutSeconds"]).toBe(300);
    expect(meta["timeoutAction"]).toBe("deny");
  });

  it("includes optional message when constraint has one", () => {
    const constraint = makeConstraint({ message: "High-risk operation — principal must approve" });
    const gate = createGate(makeCtx(), constraint);
    const response = buildGateResponse(gate);
    const content = (response["content"] as Array<Record<string, unknown>>)[0]!;
    expect((content["text"] as string)).toContain("High-risk operation");
  });

  it("does not include Note: line when constraint has no message", () => {
    const gate = createGate(makeCtx(), makeConstraint());
    const response = buildGateResponse(gate);
    const content = (response["content"] as Array<Record<string, unknown>>)[0]!;
    expect((content["text"] as string)).not.toContain("Note:");
  });
});

// ---------------------------------------------------------------------------
// Timeout behaviour (uses fake timers to avoid real wait)
// ---------------------------------------------------------------------------

describe("gate timeout", () => {
  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  it("transitions to timed_out after timeoutSeconds", () => {
    const gate = createGate(makeCtx(), makeConstraint({ timeoutSeconds: 5 }));
    expect(gate.status).toBe("pending");
    jest.advanceTimersByTime(6_000);
    expect(getGate(gate.gateId)!.status).toBe("timed_out");
  });

  it("does not time out if resolved before timeout", () => {
    const gate = createGate(makeCtx(), makeConstraint({ timeoutSeconds: 5 }));
    resolveGate(gate.gateId, "approved", "admin");
    jest.advanceTimersByTime(6_000);
    expect(getGate(gate.gateId)!.status).toBe("approved");
  });
});
