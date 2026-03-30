import type {
  MapPolicy,
  PermissionRule,
  EvaluationContext,
  EvaluationResult,
  Decision,
  Constraint,
  ConditionDef,
  RateLimitConstraint,
  ScheduleConstraint,
  SessionLimitConstraint,
  CooldownConstraint,
  SequenceConstraint,
  ChainDepthConstraint,
  RiskScoreConstraint,
  IpAllowlistConstraint,
  AnomalyDetectionConstraint,
  ApprovalGateConstraint,
  BudgetConstraint,
} from "../types.js";

// ---------------------------------------------------------------------------
// Rate limit state (in-memory — replace with Redis for multi-process)
// ---------------------------------------------------------------------------

interface RateLimitBucket {
  count: number;
  windowStart: number;
}

const rateLimitState = new Map<string, RateLimitBucket>();
const sessionCallCounts = new Map<string, Map<string, number>>();
const lastCallTime = new Map<string, number>();
const sessionCallHistory = new Map<string, string[]>();

// ---------------------------------------------------------------------------
// Pattern matching
// ---------------------------------------------------------------------------

function matchesPattern(tool: string, pattern: string): boolean {
  if (pattern.startsWith("!")) return false;
  if (pattern === "**") return true;
  if (pattern === tool) return true;

  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, ".*")
    .replace(/\*/g, "[^.]*");

  return new RegExp(`^${escaped}$`).test(tool);
}

function isNegationMatch(tool: string, pattern: string): boolean {
  if (!pattern.startsWith("!")) return false;
  return matchesPattern(tool, pattern.slice(1));
}

function ruleMatchesTool(tool: string, patterns: readonly string[]): boolean {
  for (const pattern of patterns) {
    if (isNegationMatch(tool, pattern)) return false;
  }
  for (const pattern of patterns) {
    if (!pattern.startsWith("!") && matchesPattern(tool, pattern)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Condition evaluation
// ---------------------------------------------------------------------------

function evaluateCondition(value: unknown, cond: ConditionDef): boolean {
  if (cond.pattern !== undefined) {
    if (typeof value !== "string") return false;
    if (!new RegExp(cond.pattern).test(value)) return false;
  }
  if (cond.enum !== undefined) {
    if (typeof value !== "string") return false;
    if (!cond.enum.includes(value)) return false;
  }
  if (cond.maxLength !== undefined) {
    if (typeof value !== "string") return false;
    if (value.length > cond.maxLength) return false;
  }
  if (cond.minLength !== undefined) {
    if (typeof value !== "string") return false;
    if (value.length < cond.minLength) return false;
  }
  if (cond.max !== undefined) {
    if (typeof value !== "number") return false;
    if (value > cond.max) return false;
  }
  if (cond.min !== undefined) {
    if (typeof value !== "number") return false;
    if (value < cond.min) return false;
  }
  if (cond.notContains !== undefined) {
    if (typeof value !== "string") return false;
    for (const forbidden of cond.notContains) {
      if (value.includes(forbidden)) return false;
    }
  }
  if (cond.allowedKeys !== undefined) {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
    const keys = Object.keys(value);
    if (!keys.every((k) => cond.allowedKeys?.includes(k))) return false;
  }
  return true;
}

function evaluateConditions(
  args: Record<string, unknown>,
  conditions: Record<string, ConditionDef>
): boolean {
  for (const [param, cond] of Object.entries(conditions)) {
    const value = args[param];
    if (!evaluateCondition(value, cond)) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Constraint evaluation
// ---------------------------------------------------------------------------

function evaluateRateLimit(
  constraint: RateLimitConstraint,
  ctx: EvaluationContext
): boolean {
  const key = `${constraint.scope ?? "agent"}:${ctx.agentId ?? "anon"}:${ctx.tool}`;
  const now = Date.now();
  const windowMs = constraint.windowSeconds * 1000;
  const bucket = rateLimitState.get(key);

  if (!bucket || now - bucket.windowStart > windowMs) {
    rateLimitState.set(key, { count: 1, windowStart: now });
    return true;
  }

  if (bucket.count >= constraint.max) return false;
  bucket.count++;
  return true;
}

function evaluateSchedule(constraint: ScheduleConstraint, ctx: EvaluationContext): boolean {
  const now = ctx.timestamp;
  if (constraint.daysOfWeek !== undefined) {
    // ISO weekday: 1=Mon, 7=Sun. JS getDay(): 0=Sun, 6=Sat
    const jsDay = now.getUTCDay();
    const isoDay = jsDay === 0 ? 7 : jsDay;
    if (!constraint.daysOfWeek.includes(isoDay)) return false;
  }
  if (constraint.hoursUTC !== undefined) {
    const [start, end] = constraint.hoursUTC;
    const hour = now.getUTCHours();
    if (hour < start || hour >= end) return false;
  }
  return true;
}

function evaluateSessionLimit(
  constraint: SessionLimitConstraint,
  ctx: EvaluationContext
): boolean {
  const key = `${ctx.sessionId}:${ctx.tool}`;
  const sessionMap = sessionCallCounts.get(ctx.sessionId) ?? new Map<string, number>();
  const count = sessionMap.get(ctx.tool) ?? 0;
  if (count >= constraint.max) return false;
  sessionMap.set(ctx.tool, count + 1);
  sessionCallCounts.set(ctx.sessionId, sessionMap);
  return true;
}

function evaluateCooldown(constraint: CooldownConstraint, ctx: EvaluationContext): boolean {
  const key = `${ctx.agentId ?? "anon"}:${ctx.tool}`;
  const last = lastCallTime.get(key);
  const now = Date.now();
  if (last !== undefined && now - last < constraint.seconds * 1000) return false;
  lastCallTime.set(key, now);
  return true;
}

function evaluateSequence(constraint: SequenceConstraint, ctx: EvaluationContext): boolean {
  const history = sessionCallHistory.get(ctx.sessionId) ?? [];
  if (constraint.requires) {
    for (const required of constraint.requires) {
      if (!history.includes(required)) return false;
    }
  }
  if (constraint.forbids) {
    for (const forbidden of constraint.forbids) {
      if (history.includes(forbidden)) return false;
    }
  }
  return true;
}

function evaluateChainDepth(constraint: ChainDepthConstraint, ctx: EvaluationContext): boolean {
  return (ctx.chainDepth ?? 0) <= constraint.max;
}

function evaluateRiskScore(constraint: RiskScoreConstraint, _ctx: EvaluationContext): boolean {
  // Basic heuristic — production implementation connects to AgentsID anomaly model
  return constraint.maxScore >= 0.5;
}

function evaluateIpAllowlist(constraint: IpAllowlistConstraint, ctx: EvaluationContext): boolean {
  if (!ctx.clientIp) return true; // no IP info available, pass
  return constraint.cidrs.some((cidr) => ipInCidr(ctx.clientIp!, cidr));
}

function evaluateAnomalyDetection(
  _constraint: AnomalyDetectionConstraint,
  _ctx: EvaluationContext
): boolean {
  // Stub — production connects to AgentsID anomaly detection API
  return true;
}

function isApprovalGateConstraint(c: Constraint): c is ApprovalGateConstraint {
  return c.type === "approvalGate";
}

function isBudgetConstraint(c: Constraint): c is BudgetConstraint {
  return c.type === "budget";
}

function evaluateConstraint(constraint: Constraint, ctx: EvaluationContext): boolean {
  switch (constraint.type) {
    case "schedule":
      return evaluateSchedule(constraint, ctx);
    case "rateLimit":
      return evaluateRateLimit(constraint, ctx);
    case "sessionLimit":
      return evaluateSessionLimit(constraint, ctx);
    case "cooldown":
      return evaluateCooldown(constraint, ctx);
    case "sequence":
      return evaluateSequence(constraint, ctx);
    case "chainDepth":
      return evaluateChainDepth(constraint, ctx);
    case "riskScore":
      return evaluateRiskScore(constraint, ctx);
    case "ipAllowlist":
      return evaluateIpAllowlist(constraint, ctx);
    case "anomalyDetection":
      return evaluateAnomalyDetection(constraint, ctx);
    case "dataClassification":
      return true; // Requires content inspection — stub for v1
    case "budget":
      return true; // Requires cost tracking — stub for v1
    case "approvalGate":
      return false; // Approval gates are handled as "gate" decision, not bool
    default: {
      // Unknown custom constraint — fail closed per spec
      if (!constraint.type.startsWith("x-")) return false;
      return false;
    }
  }
}

function hasApprovalGate(constraints: readonly Constraint[]): ApprovalGateConstraint | null {
  return constraints.find(isApprovalGateConstraint) ?? null;
}

// ---------------------------------------------------------------------------
// Record approved call to session history
// ---------------------------------------------------------------------------

export function recordCall(sessionId: string, tool: string): void {
  const history = sessionCallHistory.get(sessionId) ?? [];
  sessionCallHistory.set(sessionId, [...history, tool]);
}

// ---------------------------------------------------------------------------
// Main evaluation function (pure — no side effects except state maps)
// ---------------------------------------------------------------------------

export function evaluate(policy: MapPolicy, ctx: EvaluationContext): EvaluationResult {
  const start = Date.now();

  // Check policy expiry
  if (policy.expiresAt) {
    if (new Date(policy.expiresAt) < ctx.timestamp) {
      return {
        decision: "deny",
        matchedRule: null,
        reason: "Policy expired",
        constraintsEvaluated: [],
        durationMs: Date.now() - start,
      };
    }
  }

  for (let i = 0; i < policy.rules.length; i++) {
    const rule = policy.rules[i] as PermissionRule;

    // 1. Match tool pattern
    if (!ruleMatchesTool(ctx.tool, rule.tools)) continue;

    // 2. Evaluate conditions
    if (rule.conditions && !evaluateConditions(ctx.arguments, rule.conditions)) continue;

    // 3. Evaluate constraints
    const constraintsEvaluated: string[] = [];
    let constraintFailed = false;

    for (const constraint of rule.constraints ?? []) {
      constraintsEvaluated.push(constraint.type);

      // Approval gate is a special case — doesn't fail, produces "gate" decision
      if (isApprovalGateConstraint(constraint)) continue;
      if (isBudgetConstraint(constraint)) continue;

      if (!evaluateConstraint(constraint, ctx)) {
        constraintFailed = true;
        break;
      }
    }

    if (constraintFailed) continue;

    // 4. Check for approval gate
    const gate = rule.constraints ? hasApprovalGate(rule.constraints) : null;
    if (gate && rule.action === "allow") {
      return {
        decision: "gate",
        matchedRule: i,
        reason: `Approval required: ${gate.message ?? "awaiting approval"}`,
        constraintsEvaluated,
        durationMs: Date.now() - start,
      };
    }

    // 5. Return rule action
    const decision: Decision = rule.action;
    return {
      decision,
      matchedRule: i,
      reason: decision === "allow" ? "Allowed by rule" : `Denied by rule ${i}`,
      constraintsEvaluated,
      durationMs: Date.now() - start,
    };
  }

  // Default deny
  return {
    decision: "deny",
    matchedRule: null,
    reason: "No matching allow rule (default deny)",
    constraintsEvaluated: [],
    durationMs: Date.now() - start,
  };
}

// ---------------------------------------------------------------------------
// CIDR helpers (no external dependencies)
// ---------------------------------------------------------------------------

function ipInCidr(ip: string, cidr: string): boolean {
  const [range, bits] = cidr.split("/");
  if (!range || bits === undefined) return false;
  const mask = ~((1 << (32 - parseInt(bits))) - 1);
  return (ipToInt(ip) & mask) === (ipToInt(range) & mask);
}

function ipToInt(ip: string): number {
  return ip.split(".").reduce((acc, octet) => (acc << 8) + parseInt(octet), 0) >>> 0;
}
