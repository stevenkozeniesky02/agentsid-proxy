// ---------------------------------------------------------------------------
// MCP Protocol Types
// ---------------------------------------------------------------------------

export interface McpRequest {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly method: string;
  readonly params?: unknown;
}

export interface McpResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: McpError;
}

export interface McpError {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export interface ToolCallParams {
  readonly name: string;
  readonly arguments: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// MAP Policy Types
// ---------------------------------------------------------------------------

export type Action = "allow" | "deny";

export interface ConditionDef {
  readonly pattern?: string;
  readonly enum?: readonly string[];
  readonly maxLength?: number;
  readonly minLength?: number;
  readonly max?: number;
  readonly min?: number;
  readonly notContains?: readonly string[];
  readonly allowedKeys?: readonly string[];
}

export type ConstraintType =
  | "schedule"
  | "rateLimit"
  | "dataClassification"
  | "budget"
  | "sequence"
  | "sessionLimit"
  | "riskScore"
  | "ipAllowlist"
  | "chainDepth"
  | "cooldown"
  | "anomalyDetection"
  | "approvalGate"
  | `x-${string}`;

export interface ScheduleConstraint {
  readonly type: "schedule";
  readonly daysOfWeek?: readonly number[];
  readonly hoursUTC?: readonly [number, number];
  readonly timezone?: string;
}

export interface RateLimitConstraint {
  readonly type: "rateLimit";
  readonly max: number;
  readonly windowSeconds: number;
  readonly scope?: "agent" | "principal" | "global";
}

export interface DataClassificationConstraint {
  readonly type: "dataClassification";
  readonly maxLevel: "public" | "internal" | "confidential" | "restricted" | "secret";
}

export interface BudgetConstraint {
  readonly type: "budget";
  readonly currency: string;
  readonly max: number;
  readonly windowSeconds: number;
}

export interface SequenceConstraint {
  readonly type: "sequence";
  readonly requires?: readonly string[];
  readonly forbids?: readonly string[];
}

export interface SessionLimitConstraint {
  readonly type: "sessionLimit";
  readonly max: number;
}

export interface RiskScoreConstraint {
  readonly type: "riskScore";
  readonly maxScore: number;
}

export interface IpAllowlistConstraint {
  readonly type: "ipAllowlist";
  readonly cidrs: readonly string[];
}

export interface ChainDepthConstraint {
  readonly type: "chainDepth";
  readonly max: number;
}

export interface CooldownConstraint {
  readonly type: "cooldown";
  readonly seconds: number;
}

export interface AnomalyDetectionConstraint {
  readonly type: "anomalyDetection";
  readonly sensitivity: "low" | "medium" | "high";
  readonly action: "deny" | "flag";
}

export interface ApprovalGateConstraint {
  readonly type: "approvalGate";
  readonly approvers: readonly string[];
  readonly timeoutSeconds: number;
  readonly timeoutAction: "allow" | "deny";
  readonly message?: string;
}

export interface CustomConstraint {
  readonly type: `x-${string}`;
  readonly [key: string]: unknown;
}

export type Constraint =
  | ScheduleConstraint
  | RateLimitConstraint
  | DataClassificationConstraint
  | BudgetConstraint
  | SequenceConstraint
  | SessionLimitConstraint
  | RiskScoreConstraint
  | IpAllowlistConstraint
  | ChainDepthConstraint
  | CooldownConstraint
  | AnomalyDetectionConstraint
  | ApprovalGateConstraint
  | CustomConstraint;

export interface PermissionRule {
  readonly tools: readonly string[];
  readonly action: Action;
  readonly conditions?: Record<string, ConditionDef>;
  readonly constraints?: readonly Constraint[];
}

export interface MapPolicy {
  readonly version: "1.0";
  readonly agentId?: string;
  readonly issuedAt?: string;
  readonly expiresAt?: string;
  readonly rules: readonly PermissionRule[];
  readonly extensions?: Record<string, { spec: string; failBehavior: "allow" | "deny" }>;
}

// ---------------------------------------------------------------------------
// Evaluation Types
// ---------------------------------------------------------------------------

export type Decision = "allow" | "deny" | "gate";

export interface EvaluationContext {
  readonly tool: string;
  readonly arguments: Record<string, unknown>;
  readonly agentId?: string;
  readonly sessionId: string;
  readonly requestId: string;
  readonly timestamp: Date;
  readonly clientIp?: string;
  readonly chainDepth?: number;
}

export interface EvaluationResult {
  readonly decision: Decision;
  readonly matchedRule: number | null;
  readonly reason: string;
  readonly gateId?: string;
  readonly constraintsEvaluated: readonly string[];
  readonly durationMs: number;
}

// ---------------------------------------------------------------------------
// Audit Types
// ---------------------------------------------------------------------------

export interface AuditEntry {
  readonly entryId: string;
  readonly timestamp: string;
  readonly agentId: string | undefined;
  readonly sessionId: string;
  readonly tool: string;
  readonly arguments: Record<string, unknown>;
  readonly decision: Decision;
  readonly matchedRule: number | null;
  readonly reason: string;
  readonly constraintsEvaluated: readonly string[];
  readonly durationMs: number;
  readonly prevEntryHash: string;
  readonly entryHash: string;
  readonly signature: string;
}

// ---------------------------------------------------------------------------
// Gate Types
// ---------------------------------------------------------------------------

export type GateStatus = "pending" | "approved" | "denied" | "timed_out";

export interface PendingGate {
  readonly gateId: string;
  readonly tool: string;
  readonly arguments: Record<string, unknown>;
  readonly constraint: ApprovalGateConstraint;
  readonly context: EvaluationContext;
  readonly createdAt: Date;
  status: GateStatus;
  resolvedAt?: Date;
  resolvedBy?: string;
}

// ---------------------------------------------------------------------------
// Proxy Config Types
// ---------------------------------------------------------------------------

export interface ProxyConfig {
  readonly policyPath?: string;
  readonly policy?: MapPolicy;
  readonly apiKey?: string;
  readonly agentId?: string;
  readonly apiUrl: string;
  readonly auditPath?: string;
  readonly signingKeyPath?: string;
  readonly upstream: readonly string[];
  readonly logLevel: "silent" | "error" | "warn" | "info" | "debug";
}
