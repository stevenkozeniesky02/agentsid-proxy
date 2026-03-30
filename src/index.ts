// Public API — programmatic usage
export { StdioProxy } from "./transport/index.js";
export { evaluate, recordCall } from "./evaluator/index.js";
export { AuditWriter, verifyChain, generateSigningKey, redactArguments } from "./audit/index.js";
export { createGate, resolveGate, getGate, buildGateResponse } from "./gate/index.js";
export { fetchPolicy, denyAllPolicy, syncAuditEntry } from "./cloud/index.js";
export type * from "./types.js";
