import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { z } from "zod";
import {
  type ConsumerRecord,
  type FetchLike,
  generateProviderIdentity,
  type ProviderRelay,
  registerProvider,
  RelayError,
} from "../index";

const consumerSchema = z.object({
  consumerId: z.string(),
  psk: z.string(),
  label: z.string(),
  enrolledAt: z.string().optional(),
});

/** A live token we minted, kept (0600, with the rest of the state) only so revoking its consumer can kill it. */
const issuedSchema = z.object({
  consumerId: z.string(),
  provider: z.string(),
  token: z.string(),
  /** ISO-8601; entries past this are pruned. */
  expiresAt: z.string(),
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
  issued: z.array(issuedSchema).default([]),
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
    issued: [],
  };
  store.save(state);
  return { state, created: true };
}

/**
 * The relay no longer knows this provider (its database was reset): register the
 * same identity again (the provider id is derived from the key, so it is stable)
 * and keep the fresh pull-token. If another daemon on the same state file already
 * re-registered, its token is on disk: adopt it instead (a 409 means the relay holds
 * the provider under a token we lack). Only a 409 with nothing newer on disk is
 * unrecoverable here; only the relay's operator can clear that.
 */
export async function reregister(
  store: StateStore,
  relay: ProviderRelay,
  fetch?: FetchLike,
): Promise<State> {
  const adopt = (): State | undefined => {
    const disk = store.load();
    if (!disk || disk.pullToken === relay.currentPullToken) return undefined;
    relay.setPullToken(disk.pullToken);
    return disk;
  };
  const adopted = adopt();
  if (adopted) return adopted;
  const state = store.load();
  if (!state) throw new Error("no state to re-register");
  try {
    const { providerId, pullToken } = await registerProvider(state.relay, state.publicKey, fetch);
    if (providerId !== state.providerId) throw new Error("relay derived a different provider id");
    const next = { ...state, pullToken };
    store.save(next);
    relay.setPullToken(pullToken);
    return next;
  } catch (err) {
    if (err instanceof RelayError && err.status === 409) {
      const won = adopt(); // the other daemon saved its token while we were registering
      if (won) return won;
    }
    throw err;
  }
}

export type { ConsumerRecord };
