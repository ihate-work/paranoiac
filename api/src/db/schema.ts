import { sql } from "drizzle-orm";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * The Worker (W) is a blind relay. None of these tables hold mint-capable
 * material: no PEM, no app-JWT, no PSK, no plaintext token. They hold routing
 * data, opaque ciphertext, and audit metadata only. See doc/milestone-v0.1.md.
 */

/**
 * A key-provider (the browser device or the headless daemon). `publicKey` is its
 * long-term X25519 key (consumers pin it via `providerId`). `pullTokenHash`
 * authenticates the provider to W; W never stores the raw token.
 */
export const providers = sqliteTable("providers", {
  providerId: text("provider_id").primaryKey(),
  /** base64url raw X25519 public key. */
  publicKey: text("public_key").notNull(),
  /** Optional JSON WebPush subscription. Headless providers long-poll instead. */
  pushSubscription: text("push_subscription"),
  /** The provider's own choice to appear in `GET /providers` (default: not listed). */
  listed: integer("listed", { mode: "boolean" }).notNull().default(false),
  /** Self-asserted display name and `[{kind, hosts}]` JSON; hints only, never authenticated. */
  name: text("name"),
  kinds: text("kinds"),
  /** SHA-256 hex of the pull-token issued at registration (never stored raw). */
  pullTokenHash: text("pull_token_hash").notNull().unique(),
  createdAt: text("created_at").notNull().default(sql`(current_timestamp)`),
});

/** A consumer (WI) a provider has accepted. Created when an enrollment is approved. */
export const consumerRegistrations = sqliteTable("consumer_registrations", {
  consumerId: text("consumer_id").primaryKey(),
  providerId: text("provider_id").notNull(),
  label: text("label").notNull(),
  createdAt: text("created_at").notNull().default(sql`(current_timestamp)`),
  /** Set on revocation; a revoked registration routes/authenticates nothing. */
  revokedAt: text("revoked_at"),
});

/** A consumer's enrollment request, and (once decided) the provider's answer. */
export const enrollments = sqliteTable("enrollments", {
  enrollId: text("enroll_id").primaryKey(),
  providerId: text("provider_id").notNull(),
  label: text("label").notNull(),
  /** base64url raw X25519 public key of the consumer (ephemeral). */
  publicKey: text("public_key").notNull(),
  observedIp: text("observed_ip"),
  /** Unix seconds; entries older than the enrollment TTL are pruned. */
  receivedAt: integer("received_at").notNull(),
  status: text("status", { enum: ["pending", "approved", "denied"] }).notNull().default("pending"),
  consumerId: text("consumer_id"),
  confirm: text("confirm"),
});

/** A WI request awaiting the provider's decision. Body is HMAC-signed (W cannot forge it). */
export const pendingRequests = sqliteTable("pending_requests", {
  requestId: text("request_id").primaryKey(),
  consumerId: text("consumer_id").notNull(),
  /** JSON `TokenRequestBody`. W reads scope metadata for routing/audit only. */
  body: text("body").notNull(),
  mac: text("mac").notNull(),
  observedIp: text("observed_ip"),
  /** Unix seconds; entries older than the freshness window are pruned. */
  receivedAt: integer("received_at").notNull(),
});

/** H's outcome for a request; the WI polls for it. Ciphertext is opaque to W. */
export const responses = sqliteTable("responses", {
  requestId: text("request_id").primaryKey(),
  consumerId: text("consumer_id").notNull(),
  /** JSON `RequestOutcome` (issued carries an AES-GCM box; denied/error do not). */
  outcome: text("outcome").notNull(),
  createdAt: integer("created_at").notNull(),
});

/** Append-only audit. Metadata only — never a token value. */
export const auditLog = sqliteTable("audit_log", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  createdAt: text("created_at").notNull().default(sql`(current_timestamp)`),
  consumerId: text("consumer_id").notNull(),
  label: text("label"),
  requestId: text("request_id"),
  /** JSON snapshot of the requested scope (owner/repo/permissions). */
  scope: text("scope").notNull(),
  outcome: text("outcome", { enum: ["issued", "denied", "error"] }).notNull(),
  observedIp: text("observed_ip"),
  detail: text("detail"),
});

export type Provider = typeof providers.$inferSelect;
export type ConsumerRegistration = typeof consumerRegistrations.$inferSelect;
export type Enrollment = typeof enrollments.$inferSelect;
export type PendingRequestRow = typeof pendingRequests.$inferSelect;
export type ResponseRow = typeof responses.$inferSelect;
export type AuditLog = typeof auditLog.$inferSelect;
export type NewAuditLog = typeof auditLog.$inferInsert;

/** Fixed-window request counters for the open endpoints (see src/limits.ts). */
export const rateLimits = sqliteTable("rate_limits", {
  /** `<route>:<client ip>`; the ip is empty outside Cloudflare, so local dev shares one bucket. */
  key: text("key").primaryKey(),
  /** Start of the current window, unix seconds. */
  windowStart: integer("window_start").notNull(),
  count: integer("count").notNull(),
});
