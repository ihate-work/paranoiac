import { sql } from "drizzle-orm";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const auditLog = sqliteTable("audit_log", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  createdAt: text("created_at")
    .notNull()
    .default(sql`(current_timestamp)`),
  provider: text("provider").notNull(),
  caller: text("caller").notNull(),
  scope: text("scope").notNull(),
  outcome: text("outcome", { enum: ["issued", "denied", "error"] }).notNull(),
  detail: text("detail"),
});

export type AuditLog = typeof auditLog.$inferSelect;
export type NewAuditLog = typeof auditLog.$inferInsert;
