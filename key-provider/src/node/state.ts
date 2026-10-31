import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { z } from "zod";
import {
  type ConsumerRecord,
  type FetchLike,
  generateProviderIdentity,
  registerProvider,
} from "../index";

const consumerSchema = z.object({
  consumerId: z.string(),
  psk: z.string(),
  label: z.string(),
  enrolledAt: z.string().optional(),
});

const stateSchema = z.object({
  version: z.literal(1),
  /** Relay this identity is registered with. */
  relay: z.string(),
  providerId: z.string(),
  /** Shown once by W at registration; authenticates us to it. */
  pullToken: z.string(),
  /** Long-term X25519 identity (consumers pin `providerId` = hash of `publicKey`). */
  publicKey: z.string(),
  privateKey: z.string(),
  consumers: z.array(consumerSchema).default([]),
});

export type State = z.infer<typeof stateSchema>;

/** The daemon's persistent secrets, as a 0600 JSON file, written atomically. */
export class StateStore {
  constructor(readonly path: string) {}

  load(): State | null {
    if (!existsSync(this.path)) return null;
    return stateSchema.parse(JSON.parse(readFileSync(this.path, "utf8")));
  }

  save(state: State): void {
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.path);
  }
}

/**
 * Load the state, or on first run generate an identity and register it with the
 * relay. Refuses to reuse an identity registered with a different relay.
 */
export async function ensureRegistered(
  store: StateStore,
  relay: string,
  fetch?: FetchLike,
): Promise<{ state: State; created: boolean }> {
  const existing = store.load();
  if (existing) {
    if (existing.relay !== relay) {
      throw new Error(`state ${store.path} is registered with ${existing.relay}, not ${relay}`);
    }
    return { state: existing, created: false };
  }
  const identity = await generateProviderIdentity();
  const { providerId, pullToken } = await registerProvider(relay, identity.publicKey, fetch);
  if (providerId !== identity.providerId) throw new Error("relay derived a different provider id");
  const state: State = {
    version: 1,
    relay,
    providerId,
    pullToken,
    publicKey: identity.publicKey,
    privateKey: identity.privateKey,
    consumers: [],
  };
  store.save(state);
  return { state, created: true };
}

export type { ConsumerRecord };
