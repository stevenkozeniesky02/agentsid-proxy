#!/usr/bin/env node
import { readFileSync } from "fs";
import { resolve } from "path";
import { Command } from "commander";
import { StdioProxy } from "../transport/index.js";
import { fetchPolicy, denyAllPolicy } from "../cloud/index.js";
import { resolveGate } from "../gate/index.js";
import type { MapPolicy, ProxyConfig } from "../types.js";

const DEFAULT_API_URL = "https://api.agentsid.dev";

// ---------------------------------------------------------------------------
// Load policy — precedence: --policy flag > cloud > deny-all
// ---------------------------------------------------------------------------

async function loadPolicy(opts: {
  policy?: string;
  apiKey?: string;
  agentId?: string;
  apiUrl: string;
}): Promise<MapPolicy> {
  // 1. Local file
  if (opts.policy) {
    const path = resolve(opts.policy);
    try {
      const raw = readFileSync(path, "utf8");
      return JSON.parse(raw) as MapPolicy;
    } catch (err) {
      process.stderr.write(`[agentsid-proxy] ERROR Failed to load policy: ${String(err)}\n`);
      process.exit(1);
    }
  }

  // 2. Cloud
  const apiKey = opts.apiKey ?? process.env["AGENTSID_API_KEY"];
  const agentId = opts.agentId ?? process.env["AGENTSID_AGENT_ID"];
  if (apiKey && agentId) {
    const policy = await fetchPolicy(apiKey, agentId, opts.apiUrl);
    if (policy) {
      process.stderr.write("[agentsid-proxy] INFO Policy loaded from AgentsID cloud\n");
      return policy;
    }
    process.stderr.write("[agentsid-proxy] WARN Failed to fetch policy from cloud — using deny-all\n");
  }

  // 3. Local .agentsid/policy.json
  try {
    const local = readFileSync(resolve(".agentsid/policy.json"), "utf8");
    process.stderr.write("[agentsid-proxy] INFO Policy loaded from .agentsid/policy.json\n");
    return JSON.parse(local) as MapPolicy;
  } catch {
    // Not found — fall through
  }

  // 4. Deny-all
  process.stderr.write("[agentsid-proxy] WARN No policy found — all tool calls will be denied\n");
  return denyAllPolicy();
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const program = new Command();

program
  .name("agentsid-proxy")
  .description("MAP enforcement proxy for MCP servers")
  .version("0.1.0");

// ---------------------------------------------------------------------------
// proxy command (default)
// ---------------------------------------------------------------------------

program
  .command("run", { isDefault: true })
  .description("Start the proxy wrapping an upstream MCP server")
  .option("-p, --policy <path>", "Path to MAP policy JSON file")
  .option("-k, --api-key <key>", "AgentsID API key (or set AGENTSID_API_KEY)")
  .option("-a, --agent-id <id>", "Agent ID to fetch policy for (or set AGENTSID_AGENT_ID)")
  .option("--api-url <url>", "AgentsID API base URL", DEFAULT_API_URL)
  .option("--log-level <level>", "Log level: silent|error|warn|info|debug", "info")
  .argument("<command...>", "Upstream MCP server command and arguments")
  .action(async (upstream: string[], opts: {
    policy?: string;
    apiKey?: string;
    agentId?: string;
    apiUrl: string;
    logLevel: string;
  }) => {
    const policy = await loadPolicy({
      ...(opts.policy !== undefined ? { policy: opts.policy } : {}),
      ...(opts.apiKey !== undefined ? { apiKey: opts.apiKey } : {}),
      ...(opts.agentId !== undefined ? { agentId: opts.agentId } : {}),
      apiUrl: opts.apiUrl,
    });

    const resolvedApiKey = opts.apiKey ?? process.env["AGENTSID_API_KEY"];
    const resolvedAgentId = opts.agentId ?? process.env["AGENTSID_AGENT_ID"];

    const config: ProxyConfig = {
      ...(opts.policy !== undefined ? { policyPath: opts.policy } : {}),
      ...(resolvedApiKey !== undefined ? { apiKey: resolvedApiKey } : {}),
      ...(resolvedAgentId !== undefined ? { agentId: resolvedAgentId } : {}),
      policy,
      apiUrl: opts.apiUrl,
      upstream,
      logLevel: opts.logLevel as ProxyConfig["logLevel"],
    };

    const proxy = new StdioProxy(policy, config);
    proxy.start();
  });

// ---------------------------------------------------------------------------
// approve / deny commands for gate resolution
// ---------------------------------------------------------------------------

program
  .command("approve <gateId>")
  .description("Approve a pending approval gate")
  .option("--by <identity>", "Approver identity", "cli-user")
  .action((gateId: string, opts: { by: string }) => {
    const gate = resolveGate(gateId, "approved", opts.by);
    if (!gate) {
      process.stderr.write(`Gate ${gateId} not found or already resolved\n`);
      process.exit(1);
    }
    process.stdout.write(`Approved gate ${gateId} for tool: ${gate.tool}\n`);
  });

program
  .command("deny <gateId>")
  .description("Deny a pending approval gate")
  .option("--by <identity>", "Denier identity", "cli-user")
  .action((gateId: string, opts: { by: string }) => {
    const gate = resolveGate(gateId, "denied", opts.by);
    if (!gate) {
      process.stderr.write(`Gate ${gateId} not found or already resolved\n`);
      process.exit(1);
    }
    process.stdout.write(`Denied gate ${gateId} for tool: ${gate.tool}\n`);
  });

program.parse();
