import { sql } from "drizzle-orm";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * The Worker (W) is a blind relay. None of these tables hold mint-capable
 * material: no PEM, no app-JWT, no PSK, no plaintext token. They hold routing
 * data, opaque ciphertext, and audit metadata only. See doc/milestone-v0.1.md.
 */

/** A workload identity H has registered. `pullTokenHash` authenticates H to W. */
export const wiRegistrations = sqliteTable("wi_registrations", {
  wiId: text("wi_id").primaryKey(),
  label: text("label").notNull(),
  /** JSON WebPush subscription, used to notify H of a pending request. */
  pushSubscription: text("push_subscription").notNull(),
  /** SHA-256 hex of the pull-token issued to H at registration (never stored raw). */
  pullTokenHash: text("pull_token_hash").notNull(),
  createdAt: text("created_at").notNull().default(sql`(current_timestamp)`),
  /** Set on revocation; a revoked registration routes/authenticates nothing. */
  revokedAt: text("revoked_at"),
});

/** A WI request awaiting H's approval. Body is HMAC-signed (W cannot forge it). */
export const pendingRequests = sqliteTable("pending_requests", {
  requestId: text("request_id").primaryKey(),
  wiId: text("wi_id").notNull(),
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
  wiId: text("wi_id").notNull(),
  /** JSON `RequestOutcome` (issued carries an AES-GCM box; denied/error do not). */
  outcome: text("outcome").notNull(),
  createdAt: integer("created_at").notNull(),
});

/** Append-only audit. Metadata only — never a token value. */
export const auditLog = sqliteTable("audit_log", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  createdAt: text("created_at").notNull().default(sql`(current_timestamp)`),
  wiId: text("wi_id").notNull(),
  label: text("label"),
  requestId: text("request_id"),
  /** JSON snapshot of the requested scope (owner/repo/permissions). */
  scope: text("scope").notNull(),
  outcome: text("outcome", { enum: ["issued", "denied", "error"] }).notNull(),
  observedIp: text("observed_ip"),
  detail: text("detail"),
});

export type WiRegistration = typeof wiRegistrations.$inferSelect;
export type PendingRequestRow = typeof pendingRequests.$inferSelect;
export type ResponseRow = typeof responses.$inferSelect;
export type AuditLog = typeof auditLog.$inferSelect;
export type NewAuditLog = typeof auditLog.$inferInsert;
