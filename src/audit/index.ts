import {
  createHash,
  sign as cryptoSign,
  verify as cryptoVerify,
  generateKeyPairSync,
} from "crypto";
import { randomUUID } from "crypto";
import type { AuditEntry, EvaluationContext, EvaluationResult } from "../types.js";

// ---------------------------------------------------------------------------
// Secret redaction — patterns from OWASP secret detection
// ---------------------------------------------------------------------------

const SECRET_PATTERNS: readonly RegExp[] = [
  /sk-[a-zA-Z0-9]{32,}/,        // OpenAI / Anthropic keys
  /ghp_[a-zA-Z0-9]{36}/,        // GitHub personal tokens
  /github_pat_[a-zA-Z0-9_]{82}/, // GitHub fine-grained PATs
  /xoxb-[0-9-]{24,}/,            // Slack bot tokens
  /ya29\.[a-zA-Z0-9_-]{68}/,     // Google OAuth tokens
  /[Aa][Ww][Ss][_-]?[Ss][Ee][Cc][Rr][Ee][Tt]/,  // AWS secret references
  /[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]/,            // Password fields
  /[Tt][Oo][Kk][Ee][Nn]/,                         // Token fields
  /[Ss][Ee][Cc][Rr][Ee][Tt]/,                     // Secret fields
  /[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]/,               // API key fields
];

function redactValue(value: unknown): unknown {
  if (typeof value === "string") {
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.test(value)) return "[REDACTED]";
    }
    return value;
  }
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return redactObject(value as Record<string, unknown>);
  }
  if (Array.isArray(value)) {
    return value.map(redactValue);
  }
  return value;
}

function redactObject(obj: Record<string, unknown>): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(obj)) {
    // Redact by key name
    const keyLower = key.toLowerCase();
    if (
      keyLower.includes("secret") ||
      keyLower.includes("password") ||
      keyLower.includes("token") ||
      keyLower.includes("apikey") ||
      keyLower.includes("api_key") ||
      keyLower.includes("credential") ||
      keyLower.includes("private")
    ) {
      result[key] = "[REDACTED]";
    } else {
      result[key] = redactValue(val);
    }
  }
  return result;
}

export function redactArguments(args: Record<string, unknown>): Record<string, unknown> {
  return redactObject(args);
}

// ---------------------------------------------------------------------------
// Hash chain
// ---------------------------------------------------------------------------

function canonicalize(entry: Omit<AuditEntry, "entryHash" | "signature">): string {
  return JSON.stringify(entry, Object.keys(entry).sort());
}

function sha256(data: string): string {
  return `sha256:${createHash("sha256").update(data, "utf8").digest("hex")}`;
}

// ---------------------------------------------------------------------------
// Signing key management
// ---------------------------------------------------------------------------

export interface SigningKey {
  readonly privateKey: string;
  readonly publicKey: string;
}

export function generateSigningKey(): SigningKey {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  return { privateKey, publicKey };
}

function sign(data: string, privateKey: string): string {
  // Ed25519 uses null algorithm — hashing is baked into the curve
  const sig = cryptoSign(null, Buffer.from(data, "utf8"), privateKey);
  return `ed25519:${sig.toString("base64")}`;
}

export function verifySignature(data: string, signature: string, publicKey: string): boolean {
  if (!signature.startsWith("ed25519:")) return false;
  const sigB64 = signature.slice("ed25519:".length);
  try {
    return cryptoVerify(
      null,
      Buffer.from(data, "utf8"),
      publicKey,
      Buffer.from(sigB64, "base64")
    );
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Audit writer
// ---------------------------------------------------------------------------

export class AuditWriter {
  private prevHash: string = "genesis";
  private readonly privateKey: string;

  constructor(signingKey: SigningKey) {
    this.privateKey = signingKey.privateKey;
  }

  write(
    ctx: EvaluationContext,
    result: EvaluationResult
  ): AuditEntry {
    const redactedArgs = redactArguments(ctx.arguments);

    const partial: Omit<AuditEntry, "entryHash" | "signature"> = {
      entryId: randomUUID(),
      timestamp: ctx.timestamp.toISOString(),
      agentId: ctx.agentId,
      sessionId: ctx.sessionId,
      tool: ctx.tool,
      arguments: redactedArgs,
      decision: result.decision,
      matchedRule: result.matchedRule,
      reason: result.reason,
      constraintsEvaluated: result.constraintsEvaluated,
      durationMs: result.durationMs,
      prevEntryHash: this.prevHash,
    };

    const canonical = canonicalize(partial);
    const entryHash = sha256(canonical);
    const signature = sign(canonical, this.privateKey);

    const entry: AuditEntry = { ...partial, entryHash, signature };
    this.prevHash = entryHash;
    return entry;
  }
}

// ---------------------------------------------------------------------------
// Chain verification
// ---------------------------------------------------------------------------

export function verifyChain(entries: readonly AuditEntry[], publicKey: string): boolean {
  let expectedPrev = "genesis";

  for (const entry of entries) {
    if (entry.prevEntryHash !== expectedPrev) return false;

    const { entryHash, signature, ...rest } = entry;
    const canonical = canonicalize(rest);

    if (sha256(canonical) !== entryHash) return false;
    if (!verifySignature(canonical, signature, publicKey)) return false;

    expectedPrev = entryHash;
  }

  return true;
}
