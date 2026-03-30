import {
  AuditWriter,
  verifyChain,
  verifySignature,
  generateSigningKey,
  redactArguments,
} from "../../src/audit/index.js";
import type { EvaluationContext, EvaluationResult } from "../../src/types.js";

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

function makeResult(overrides: Partial<EvaluationResult> = {}): EvaluationResult {
  return {
    decision: "allow",
    matchedRule: 0,
    reason: "rule 0 matched",
    constraintsEvaluated: [],
    durationMs: 1,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Secret redaction — by key name
// ---------------------------------------------------------------------------

describe("redactArguments — key-name redaction", () => {
  it("redacts keys containing 'secret'", () => {
    const result = redactArguments({ mySecret: "s3cr3t", other: "ok" });
    expect(result["mySecret"]).toBe("[REDACTED]");
    expect(result["other"]).toBe("ok");
  });

  it("redacts keys containing 'password'", () => {
    const result = redactArguments({ userPassword: "hunter2" });
    expect(result["userPassword"]).toBe("[REDACTED]");
  });

  it("redacts keys containing 'token'", () => {
    const result = redactArguments({ accessToken: "abc123" });
    expect(result["accessToken"]).toBe("[REDACTED]");
  });

  it("redacts keys containing 'apikey' (case-insensitive)", () => {
    const result = redactArguments({ ApiKey: "key-value" });
    expect(result["ApiKey"]).toBe("[REDACTED]");
  });

  it("redacts keys containing 'api_key'", () => {
    const result = redactArguments({ api_key: "key-value" });
    expect(result["api_key"]).toBe("[REDACTED]");
  });

  it("redacts keys containing 'credential'", () => {
    const result = redactArguments({ dbCredential: "cred" });
    expect(result["dbCredential"]).toBe("[REDACTED]");
  });

  it("redacts keys containing 'private'", () => {
    const result = redactArguments({ privateKey: "pem-data" });
    expect(result["privateKey"]).toBe("[REDACTED]");
  });

  it("does not redact innocuous keys", () => {
    const result = redactArguments({ owner: "myorg", repo: "myrepo", branch: "main" });
    expect(result["owner"]).toBe("myorg");
    expect(result["repo"]).toBe("myrepo");
    expect(result["branch"]).toBe("main");
  });
});

// ---------------------------------------------------------------------------
// Secret redaction — by value pattern
// ---------------------------------------------------------------------------

describe("redactArguments — value-pattern redaction", () => {
  it("redacts OpenAI / Anthropic sk- keys", () => {
    const result = redactArguments({ content: "sk-abcdefghijklmnopqrstuvwxyz123456789" });
    expect(result["content"]).toBe("[REDACTED]");
  });

  it("redacts GitHub PATs (ghp_)", () => {
    const result = redactArguments({ msg: "token is ghp_" + "a".repeat(36) });
    expect(result["msg"]).toBe("[REDACTED]");
  });

  it("redacts Slack bot tokens (xoxb-)", () => {
    const result = redactArguments({ webhook: "xoxb-123456789012-123456789012" });
    expect(result["webhook"]).toBe("[REDACTED]");
  });

  it("does not redact normal strings", () => {
    const result = redactArguments({ message: "Hello world, how are you?" });
    expect(result["message"]).toBe("Hello world, how are you?");
  });
});

// ---------------------------------------------------------------------------
// Secret redaction — nested and array
// ---------------------------------------------------------------------------

describe("redactArguments — nested structures", () => {
  it("redacts secrets nested in objects", () => {
    const result = redactArguments({
      config: { apiKey: "secret-key", endpoint: "https://api.example.com" },
    });
    const config = result["config"] as Record<string, unknown>;
    expect(config["apiKey"]).toBe("[REDACTED]");
    expect(config["endpoint"]).toBe("https://api.example.com");
  });

  it("redacts secrets inside arrays", () => {
    const result = redactArguments({
      items: ["normal", "sk-abcdefghijklmnopqrstuvwxyz123456789"],
    });
    const items = result["items"] as unknown[];
    expect(items[0]).toBe("normal");
    expect(items[1]).toBe("[REDACTED]");
  });
});

// ---------------------------------------------------------------------------
// AuditWriter — basic entry structure
// ---------------------------------------------------------------------------

describe("AuditWriter — entry structure", () => {
  const key = generateSigningKey();
  const writer = new AuditWriter(key);

  it("produces an entry with required fields", () => {
    const ctx = makeCtx();
    const result = makeResult();
    const entry = writer.write(ctx, result);

    expect(typeof entry.entryId).toBe("string");
    expect(entry.tool).toBe("github.push_files");
    expect(entry.decision).toBe("allow");
    expect(typeof entry.entryHash).toBe("string");
    expect(entry.entryHash.startsWith("sha256:")).toBe(true);
    expect(entry.signature.startsWith("ed25519:")).toBe(true);
  });

  it("first entry has prevEntryHash = 'genesis'", () => {
    const freshWriter = new AuditWriter(generateSigningKey());
    const entry = freshWriter.write(makeCtx(), makeResult());
    expect(entry.prevEntryHash).toBe("genesis");
  });

  it("subsequent entries chain to previous hash", () => {
    const freshWriter = new AuditWriter(generateSigningKey());
    const e1 = freshWriter.write(makeCtx(), makeResult());
    const e2 = freshWriter.write(makeCtx(), makeResult());
    expect(e2.prevEntryHash).toBe(e1.entryHash);
  });

  it("redacts arguments before writing", () => {
    const freshWriter = new AuditWriter(generateSigningKey());
    const entry = freshWriter.write(
      makeCtx({ arguments: { password: "hunter2", repo: "myrepo" } }),
      makeResult()
    );
    const args = entry.arguments as Record<string, unknown>;
    expect(args["password"]).toBe("[REDACTED]");
    expect(args["repo"]).toBe("myrepo");
  });
});

// ---------------------------------------------------------------------------
// verifyChain — valid chain
// ---------------------------------------------------------------------------

describe("verifyChain — valid chain", () => {
  it("returns true for an empty chain", () => {
    const key = generateSigningKey();
    expect(verifyChain([], key.publicKey)).toBe(true);
  });

  it("returns true for a single valid entry", () => {
    const key = generateSigningKey();
    const writer = new AuditWriter(key);
    const entry = writer.write(makeCtx(), makeResult());
    expect(verifyChain([entry], key.publicKey)).toBe(true);
  });

  it("returns true for a multi-entry valid chain", () => {
    const key = generateSigningKey();
    const writer = new AuditWriter(key);
    const entries = [
      writer.write(makeCtx(), makeResult()),
      writer.write(makeCtx(), makeResult({ decision: "deny" })),
      writer.write(makeCtx(), makeResult()),
    ];
    expect(verifyChain(entries, key.publicKey)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// verifyChain — tampered chain
// ---------------------------------------------------------------------------

describe("verifyChain — tampered chain", () => {
  it("fails when an entry's prevEntryHash is wrong", () => {
    const key = generateSigningKey();
    const writer = new AuditWriter(key);
    const e1 = writer.write(makeCtx(), makeResult());
    const e2 = writer.write(makeCtx(), makeResult());
    // Break the chain link
    const tampered = { ...e2, prevEntryHash: "sha256:badhash" };
    expect(verifyChain([e1, tampered], key.publicKey)).toBe(false);
  });

  it("fails when entry hash is tampered", () => {
    const key = generateSigningKey();
    const writer = new AuditWriter(key);
    const entry = writer.write(makeCtx(), makeResult());
    const tampered = { ...entry, entryHash: "sha256:tampered" };
    expect(verifyChain([tampered], key.publicKey)).toBe(false);
  });

  it("fails when entry content is modified", () => {
    const key = generateSigningKey();
    const writer = new AuditWriter(key);
    const entry = writer.write(makeCtx(), makeResult());
    // Change the decision without updating hash or signature
    const tampered = { ...entry, decision: "deny" as const };
    expect(verifyChain([tampered], key.publicKey)).toBe(false);
  });

  it("fails with wrong public key", () => {
    const key1 = generateSigningKey();
    const key2 = generateSigningKey();
    const writer = new AuditWriter(key1);
    const entry = writer.write(makeCtx(), makeResult());
    // Verify with a different public key
    expect(verifyChain([entry], key2.publicKey)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// verifySignature — standalone
// ---------------------------------------------------------------------------

describe("verifySignature", () => {
  it("returns true for a valid signature", () => {
    const key = generateSigningKey();
    const writer = new AuditWriter(key);
    const entry = writer.write(makeCtx(), makeResult());
    const { entryHash: _entryHash, signature, ...rest } = entry;
    const canonical = JSON.stringify(rest, Object.keys(rest).sort());
    expect(verifySignature(canonical, signature, key.publicKey)).toBe(true);
  });

  it("returns false for a bad signature prefix", () => {
    const key = generateSigningKey();
    expect(verifySignature("data", "rsa:invalidsig", key.publicKey)).toBe(false);
  });

  it("returns false for a corrupted signature", () => {
    const key = generateSigningKey();
    const writer = new AuditWriter(key);
    const entry = writer.write(makeCtx(), makeResult());
    const { entryHash: _entryHash2, signature: _sig, ...rest } = entry;
    const canonical = JSON.stringify(rest, Object.keys(rest).sort());
    const corrupted = "ed25519:" + "AAAA".repeat(20);
    expect(verifySignature(canonical, corrupted, key.publicKey)).toBe(false);
  });
});
