interface Env {
  /** Audit log + relay queues (D1). Holds no mint-capable material. */
  DB: D1Database;
  /** VAPID keypair for best-effort WebPush tickles. Not mint-capable. */
  VAPID_PUBLIC_KEY: string;
  VAPID_PRIVATE_KEY: string;
  VAPID_SUBJECT?: string;
}
