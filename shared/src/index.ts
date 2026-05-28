import { z } from "zod";

/**
 * paranoiac v0.1 relay protocol.
 *
 * Three actors (see doc/milestone-v0.1.md):
 *   - H  : handheld webui/PWA. Holds the PRF-encrypted vault (PEM + per-WI PSKs),
 *          approves requests, signs the app-JWT, mints at GitHub, encrypts the
 *          token to the WI's PSK.
 *   - WI : workload identity. A generated bash `paranoiac` script holding
 *          {wi_id, psk}. Signs requests (HMAC) and decrypts responses (AES-GCM).
 *   - W  : the Worker. A *blind* relay + metadata audit. Never sees the PEM,
 *          app-JWT, PSK, or plaintext token — only the schemas below.
 *
 * The provider dimension is kept extensible (discriminated union on `provider`),
 * though github-app is the only provider in v0.1.
 */

/* ------------------------------------------------------------------ *
 * Shared primitives
 * ------------------------------------------------------------------ */

/** Opaque WI identifier (url-safe random string). Non-secret; W routes by it. */
export const wiIdSchema = z.string().min(8).max(128);

/** Per-request correlation id (uuid). NOT enforced single-use (see fork B). */
export const requestIdSchema = z.string().uuid();

/** Unix seconds. H accepts a request only within [now-5min, now+60s]. */
export const issuedAtSchema = z.number().int().positive();

/** HMAC-SHA256 over the canonical request body, lower-hex. */
export const macSchema = z.string().regex(/^[0-9a-f]{64}$/, "expected 64 lower-hex chars");

/** base64 (std) blobs for AES-256-GCM. */
const b64 = z.string().min(1);

/* ------------------------------------------------------------------ *
 * Provider scope — what token is being asked for
 * ------------------------------------------------------------------ */

/**
 * GitHub App installation-token permissions, e.g. { contents: "read" }.
 * Keys are GitHub permission names; left open (z.string) since GitHub adds them.
 * Omitted ⇒ H applies the v0.1 default of `{ contents: "read" }`.
 */
export const githubPermissionsSchema = z.record(
  z.string().min(1),
  z.enum(["read", "write", "admin"]),
);

export const githubAppScopeSchema = z.object({
  provider: z.literal("github-app"),
  owner: z.string().min(1),
  repo: z.string().min(1),
  permissions: githubPermissionsSchema.optional(),
});

/** Discriminated union so new providers slot in without touching the envelope. */
export const scopeSchema = z.discriminatedUnion("provider", [
  githubAppScopeSchema,
]);

export type ProviderId = z.infer<typeof scopeSchema>["provider"];

/* ------------------------------------------------------------------ *
 * 1. Signed request  (WI → W → H)
 * ------------------------------------------------------------------ */

/**
 * The HMAC-protected body. The mac covers the canonical JSON of *exactly* this
 * object, so W (which can read it for routing/audit) cannot alter the scope.
 */
export const tokenRequestBodySchema = z.object({
  wiId: wiIdSchema,
  requestId: requestIdSchema,
  issuedAt: issuedAtSchema,
  /** Optional human-readable reason shown on H's approval screen (fork C). */
  reason: z.string().max(280).optional(),
  scope: scopeSchema,
});

/** What the WI POSTs to W. */
export const signedTokenRequestSchema = z.object({
  body: tokenRequestBodySchema,
  mac: macSchema,
});

/* ------------------------------------------------------------------ *
 * 2. WI registration  (H → W)  — no PSK ever leaves H
 * ------------------------------------------------------------------ */

/** Standard WebPush subscription, so W can notify H of a pending request. */
export const pushSubscriptionSchema = z.object({
  endpoint: z.string().url(),
  keys: z.object({
    p256dh: z.string().min(1),
    auth: z.string().min(1),
  }),
});

export const wiRegistrationSchema = z.object({
  wiId: wiIdSchema,
  label: z.string().min(1).max(120),
  pushSubscription: pushSubscriptionSchema,
});

/** Best-effort deregister on revocation (fork A). */
export const wiDeregistrationSchema = z.object({
  wiId: wiIdSchema,
});

/* ------------------------------------------------------------------ *
 * 3. Pending item  (W → H, when H pulls the queue)
 * ------------------------------------------------------------------ */

export const pendingRequestSchema = z.object({
  signed: signedTokenRequestSchema,
  /** W-observed metadata, shown to the human (W-asserted — see fork C caveat). */
  observedIp: z.string().optional(),
  receivedAt: z.number().int().positive(),
});

/* ------------------------------------------------------------------ *
 * 4. Outcome  (H → W → WI)
 * ------------------------------------------------------------------ */

/** AES-256-GCM box the WI decrypts with a key derived from its PSK. */
export const encryptedResponseSchema = z.object({
  /** 96-bit IV, base64. */
  iv: b64,
  /** ciphertext ‖ GCM tag, base64. AAD = `${requestId}:${wiId}`. */
  ciphertext: b64,
});

/**
 * The plaintext *inside* the box (never transits in the clear; defined here so
 * the WI script and tests agree on the shape after decryption).
 */
export const grantedTokenSchema = z.object({
  token: z.string().min(1),
  expiresAt: z.string().datetime(),
  requestId: requestIdSchema,
});

export const requestOutcomeSchema = z.discriminatedUnion("status", [
  z.object({
    status: z.literal("issued"),
    wiId: wiIdSchema,
    requestId: requestIdSchema,
    response: encryptedResponseSchema,
  }),
  z.object({
    status: z.literal("denied"),
    wiId: wiIdSchema,
    requestId: requestIdSchema,
  }),
  z.object({
    status: z.literal("error"),
    wiId: wiIdSchema,
    requestId: requestIdSchema,
    detail: z.string().optional(),
  }),
]);

/* ------------------------------------------------------------------ *
 * 5. Audit row  (W → H audit viewer)
 * ------------------------------------------------------------------ */

export const auditOutcomeSchema = z.enum(["issued", "denied", "error"]);

export const auditEntrySchema = z.object({
  id: z.number().int(),
  createdAt: z.string(),
  wiId: wiIdSchema,
  label: z.string().optional(),
  requestId: requestIdSchema.optional(),
  /** JSON snapshot of the requested scope (owner/repo/permissions). */
  scope: scopeSchema,
  outcome: auditOutcomeSchema,
  observedIp: z.string().optional(),
  detail: z.string().nullish(),
});

/* ------------------------------------------------------------------ *
 * Inferred types
 * ------------------------------------------------------------------ */

export type GithubPermissions = z.infer<typeof githubPermissionsSchema>;
export type GithubAppScope = z.infer<typeof githubAppScopeSchema>;
export type Scope = z.infer<typeof scopeSchema>;
export type TokenRequestBody = z.infer<typeof tokenRequestBodySchema>;
export type SignedTokenRequest = z.infer<typeof signedTokenRequestSchema>;
export type PushSubscription = z.infer<typeof pushSubscriptionSchema>;
export type WiRegistration = z.infer<typeof wiRegistrationSchema>;
export type WiDeregistration = z.infer<typeof wiDeregistrationSchema>;
export type PendingRequest = z.infer<typeof pendingRequestSchema>;
export type EncryptedResponse = z.infer<typeof encryptedResponseSchema>;
export type GrantedToken = z.infer<typeof grantedTokenSchema>;
export type RequestOutcome = z.infer<typeof requestOutcomeSchema>;
export type AuditOutcome = z.infer<typeof auditOutcomeSchema>;
export type AuditEntry = z.infer<typeof auditEntrySchema>;
