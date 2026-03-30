import type { MapPolicy } from "../types.js";

// ---------------------------------------------------------------------------
// Fetch policy from AgentsID cloud
// All network errors fail closed (return null → caller uses deny-all)
// ---------------------------------------------------------------------------

export async function fetchPolicy(
  apiKey: string,
  agentId: string,
  apiUrl: string
): Promise<MapPolicy | null> {
  const url = `${apiUrl}/api/v1/agents/${encodeURIComponent(agentId)}/policy`;

  let response: Response;
  try {
    response = await fetch(url, {
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
        "User-Agent": "@agentsid/proxy",
      },
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    // Network error — fail closed
    return null;
  }

  if (!response.ok) return null;

  let data: unknown;
  try {
    data = await response.json();
  } catch {
    return null;
  }

  if (!isValidPolicy(data)) return null;
  return data;
}

// ---------------------------------------------------------------------------
// Sync audit entry to AgentsID cloud (fire-and-forget, never throws)
// ---------------------------------------------------------------------------

export async function syncAuditEntry(
  entry: unknown,
  apiKey: string,
  apiUrl: string
): Promise<void> {
  try {
    await fetch(`${apiUrl}/api/v1/audit`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
        "User-Agent": "@agentsid/proxy",
      },
      body: JSON.stringify(entry),
      signal: AbortSignal.timeout(3000),
    });
  } catch {
    // Silently ignore — audit sync is best-effort, local chain is source of truth
  }
}

// ---------------------------------------------------------------------------
// Deny-all fallback policy
// ---------------------------------------------------------------------------

export function denyAllPolicy(): MapPolicy {
  return {
    version: "1.0",
    rules: [],
  };
}

// ---------------------------------------------------------------------------
// Basic structural validation (full validation via Zod schema in production)
// ---------------------------------------------------------------------------

function isValidPolicy(data: unknown): data is MapPolicy {
  if (typeof data !== "object" || data === null) return false;
  const p = data as Record<string, unknown>;
  if (p["version"] !== "1.0") return false;
  if (!Array.isArray(p["rules"])) return false;
  return true;
}
