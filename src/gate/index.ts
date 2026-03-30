import { randomUUID } from "crypto";
import type {
  PendingGate,
  GateStatus,
  ApprovalGateConstraint,
  EvaluationContext,
} from "../types.js";

// ---------------------------------------------------------------------------
// In-memory gate store — production syncs to AgentsID cloud
// ---------------------------------------------------------------------------

const gates = new Map<string, PendingGate>();

// ---------------------------------------------------------------------------
// Create a pending gate
// ---------------------------------------------------------------------------

export function createGate(
  ctx: EvaluationContext,
  constraint: ApprovalGateConstraint
): PendingGate {
  const gate: PendingGate = {
    gateId: randomUUID(),
    tool: ctx.tool,
    arguments: ctx.arguments,
    constraint,
    context: ctx,
    createdAt: new Date(),
    status: "pending",
  };

  gates.set(gate.gateId, gate);

  // Auto-timeout — unref so this timer doesn't keep the process alive
  setTimeout(() => {
    const g = gates.get(gate.gateId);
    if (g && g.status === "pending") {
      g.status = "timed_out";
      g.resolvedAt = new Date();
    }
  }, constraint.timeoutSeconds * 1000).unref();

  return gate;
}

// ---------------------------------------------------------------------------
// Resolve a gate (approve or deny)
// ---------------------------------------------------------------------------

export function resolveGate(
  gateId: string,
  resolution: "approved" | "denied",
  resolvedBy: string
): PendingGate | null {
  const gate = gates.get(gateId);
  if (!gate || gate.status !== "pending") return null;
  gate.status = resolution;
  gate.resolvedAt = new Date();
  gate.resolvedBy = resolvedBy;
  return gate;
}

// ---------------------------------------------------------------------------
// Check gate status
// ---------------------------------------------------------------------------

export function getGate(gateId: string): PendingGate | null {
  return gates.get(gateId) ?? null;
}

// ---------------------------------------------------------------------------
// Build non-blocking MCP response for a pending gate
// Learned from tomjwxf/protect-mcp: never block stdio pipe waiting for approval
// ---------------------------------------------------------------------------

export function buildGateResponse(gate: PendingGate): Record<string, unknown> {
  return {
    content: [
      {
        type: "text",
        text: [
          `Action requires approval before proceeding.`,
          `Tool: ${gate.tool}`,
          `Gate ID: ${gate.gateId}`,
          ``,
          `To approve: agentsid-proxy approve ${gate.gateId}`,
          `To deny:    agentsid-proxy deny ${gate.gateId}`,
          `Timeout: ${String(gate.constraint.timeoutSeconds)}s`,
          gate.constraint.message ? `\nNote: ${gate.constraint.message}` : "",
        ]
          .filter(Boolean)
          .join("\n"),
      },
    ],
    _map: {
      gateId: gate.gateId,
      status: "pending",
      timeoutSeconds: gate.constraint.timeoutSeconds,
      timeoutAction: gate.constraint.timeoutAction,
    },
  };
}

// ---------------------------------------------------------------------------
// Get gate final decision (after approval/denial/timeout)
// ---------------------------------------------------------------------------

export function getGateDecision(gateId: string): GateStatus | null {
  return gates.get(gateId)?.status ?? null;
}
