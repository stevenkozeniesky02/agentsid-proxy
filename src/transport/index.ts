import { spawn } from "child_process";
import { createInterface } from "readline";
import { randomUUID } from "crypto";
import { evaluate, recordCall } from "../evaluator/index.js";
import { AuditWriter, generateSigningKey } from "../audit/index.js";
import { createGate, buildGateResponse } from "../gate/index.js";
import type {
  McpRequest,
  McpResponse,
  ToolCallParams,
  MapPolicy,
  EvaluationContext,
  ProxyConfig,
  ApprovalGateConstraint,
  Constraint,
} from "../types.js";

// ---------------------------------------------------------------------------
// MCP error codes
// ---------------------------------------------------------------------------

const MCP_ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  POLICY_DENIED: -32000,
} as const;

// ---------------------------------------------------------------------------
// Logging (writes to stderr to avoid polluting stdio MCP channel)
// ---------------------------------------------------------------------------

function makeLogger(level: ProxyConfig["logLevel"]): {
  info: (msg: string) => void;
  warn: (msg: string) => void;
  error: (msg: string) => void;
  debug: (msg: string) => void;
} {
  const levels = { silent: 0, error: 1, warn: 2, info: 3, debug: 4 };
  const current = levels[level];
  const write = (prefix: string, msg: string): void => {
    process.stderr.write(`[agentsid-proxy] ${prefix} ${msg}\n`);
  };
  return {
    error: (msg): void => { if (current >= 1) write("ERROR", msg); },
    warn: (msg): void => { if (current >= 2) write("WARN", msg); },
    info: (msg): void => { if (current >= 3) write("INFO", msg); },
    debug: (msg): void => { if (current >= 4) write("DEBUG", msg); },
  };
}

// ---------------------------------------------------------------------------
// JSON-RPC helpers
// ---------------------------------------------------------------------------

function makeErrorResponse(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown
): McpResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: { code, message, ...(data !== undefined ? { data } : {}) },
  };
}

function makeSuccessResponse(id: string | number | null, result: unknown): McpResponse {
  return { jsonrpc: "2.0", id, result };
}

function isToolCall(method: string): boolean {
  return method === "tools/call";
}

function parseToolCallParams(params: unknown): ToolCallParams | null {
  if (typeof params !== "object" || params === null) return null;
  const p = params as Record<string, unknown>;
  if (typeof p.name !== "string") return null;
  const args = (typeof p.arguments === "object" && p.arguments !== null)
    ? p.arguments as Record<string, unknown>
    : {};
  return { name: p.name, arguments: args };
}

function getApprovalGate(constraints?: readonly Constraint[]): ApprovalGateConstraint | null {
  if (!constraints) return null;
  return constraints.find(
    (c): c is ApprovalGateConstraint => c.type === "approvalGate"
  ) ?? null;
}

// ---------------------------------------------------------------------------
// Stdio proxy
// ---------------------------------------------------------------------------

export class StdioProxy {
  private readonly policy: MapPolicy;
  private readonly config: ProxyConfig;
  private readonly auditWriter: AuditWriter;
  private readonly sessionId: string;
  private readonly log: ReturnType<typeof makeLogger>;

  constructor(policy: MapPolicy, config: ProxyConfig) {
    this.policy = policy;
    this.config = config;
    this.sessionId = randomUUID();
    this.log = makeLogger(config.logLevel);
    // Generate ephemeral signing key if none provided
    const signingKey = generateSigningKey();
    this.auditWriter = new AuditWriter(signingKey);
  }

  start(): void {
    const [cmd, ...args] = this.config.upstream;
    if (!cmd) throw new Error("No upstream command specified");

    this.log.info(`Starting upstream: ${cmd} ${args.join(" ")}`);
    this.log.info(`Session: ${this.sessionId}`);
    this.log.info(`Policy rules: ${String(this.policy.rules.length)}`);

    const upstream = spawn(cmd, args, {
      stdio: ["pipe", "pipe", "inherit"],
      env: { ...process.env },
    });
    const upstreamStdin = upstream.stdin;
    const upstreamStdout = upstream.stdout;

    upstream.on("error", (err) => {
      this.log.error(`Upstream spawn error: ${err.message}`);
      process.exit(1);
    });

    upstream.on("exit", (code) => {
      this.log.info(`Upstream exited with code ${String(code ?? 0)}`);
      process.exit(code ?? 0);
    });

    // Client → proxy
    const clientReader = createInterface({ input: process.stdin, crlfDelay: Infinity });

    clientReader.on("line", (line) => {
      if (!line.trim()) return;

      let request: McpRequest;
      try {
        request = JSON.parse(line) as McpRequest;
      } catch {
        const response = makeErrorResponse(null, MCP_ERROR_CODES.PARSE_ERROR, "Parse error");
        process.stdout.write(JSON.stringify(response) + "\n");
        return;
      }

      if (isToolCall(request.method)) {
        const params = parseToolCallParams(request.params);
        if (!params) {
          const response = makeErrorResponse(
            request.id,
            MCP_ERROR_CODES.INVALID_PARAMS,
            "Invalid tools/call params"
          );
          process.stdout.write(JSON.stringify(response) + "\n");
          return;
        }

        const ctx: EvaluationContext = {
          tool: params.name,
          arguments: params.arguments,
          ...(this.config.agentId !== undefined ? { agentId: this.config.agentId } : {}),
          sessionId: this.sessionId,
          requestId: randomUUID(),
          timestamp: new Date(),
        };

        const result = evaluate(this.policy, ctx);
        const entry = this.auditWriter.write(ctx, result);

        this.log.info(
          `[${result.decision.toUpperCase()}] ${params.name} — ${result.reason}`
        );
        this.log.debug(`Audit entry: ${entry.entryId}`);

        if (result.decision === "deny") {
          const response = makeErrorResponse(
            request.id,
            MCP_ERROR_CODES.POLICY_DENIED,
            `Tool call denied: ${result.reason}`,
            { receipt: entry.entryHash, rule: result.matchedRule }
          );
          process.stdout.write(JSON.stringify(response) + "\n");
          return;
        }

        if (result.decision === "gate") {
          // Find the approval gate constraint
          const rule = result.matchedRule !== null
            ? this.policy.rules[result.matchedRule]
            : null;
          const gateConstraint = rule ? getApprovalGate(rule.constraints) : null;

          if (gateConstraint) {
            const gate = createGate(ctx, gateConstraint);
            const gateResult = buildGateResponse(gate);
            const response = makeSuccessResponse(request.id, gateResult);
            process.stdout.write(JSON.stringify(response) + "\n");
            return;
          }
        }

        // Allow — record and forward to upstream
        recordCall(this.sessionId, params.name);
        upstreamStdin.write(line + "\n");
        return;
      }

      // Non-tool-call methods pass through unchanged
      upstreamStdin.write(line + "\n");
    });

    clientReader.on("close", () => {
      upstreamStdin.end();
    });

    // Upstream → client (pass through unchanged)
    const upstreamReader = createInterface({
      input: upstreamStdout,
      crlfDelay: Infinity,
    });

    upstreamReader.on("line", (line) => {
      if (!line.trim()) return;
      process.stdout.write(line + "\n");
    });
  }
}
