import type {
  GithubPermissions,
  PendingEnrollment,
  PendingRequest,
  ProviderMeta,
} from "@paranoiac/shared";
import {
  approve,
  approveEnrollment,
  type ConsumerRecord,
  DEFAULT_GITHUB_PERMISSIONS,
  deny,
  evaluate,
  type FetchLike,
  fingerprint,
  permissionsWithin,
  type PolicyDecision,
  type ProviderRelayPort,
  RelayError,
  type VerifiedRequest,
  verifyPending,
} from "../index";
import { buildProviders, type ConfigSource } from "./config";
import type { State, StateStore } from "./state";

export type Mode = "auto" | "manual";

export interface RequestItem {
  kind: "request";
  n: number;
  key: string;
  request: VerifiedRequest;
  description: string;
  /** What the policy says (advisory in manual mode). */
  advice: PolicyDecision;
  /** How it got here, in order: policy rules, mode, grants. Shown by `show`. */
  steps: string[];
}

export interface EnrollItem {
  kind: "enroll";
  n: number;
  key: string;
  enrollId: string;
  label: string;
  consumerPublicKey: string;
  /** The value the human compares against what the consumer printed. */
  fingerprint: string;
  observedIp?: string;
  receivedAt: number;
}

export type Item = RequestItem | EnrollItem;

/** A human's "approve this, and keep approving the same thing for a while". In memory only: a restart forgets it. */
export interface Grant {
  id: number;
  consumerId: string;
  label: string;
  provider: string;
  /** `owner/repo`, lower-cased. */
  repo: string;
  permissions: Record<string, string>;
  /** ms since epoch. */
  expiresAt: number;
}

/** Longest grant a human can give. */
export const MAX_GRANT_MS = 24 * 3600_000;

/** `90s`, `30m`, `2h` (bare numbers are minutes). Throws on anything else or > 24h. */
export function parseDuration(s: string): number {
  const m = /^(\d+)([smh]?)$/.exec(s.trim());
  if (!m) throw new Error(`bad duration "${s}" (examples: 30m, 2h, 90s)`);
  const ms = Number(m[1])
    * { s: 1000, m: 60_000, h: 3600_000, "": 60_000 }[m[2] as "s" | "m" | "h" | ""];
  if (ms <= 0) throw new Error("duration must be positive");
  if (ms > MAX_GRANT_MS) throw new Error("grants are capped at 24h");
  return ms;
}

export interface DaemonDeps {
  state: StateStore;
  relay: ProviderRelayPort;
  config: ConfigSource;
  fetch?: FetchLike;
  /** Output sink (the REPL prints above its prompt). */
  log: (line: string) => void;
  /** Called when something needs a human (the REPL rings the bell). */
  notify?: (item: Item) => void;
  mode?: Mode;
  now?: () => number;
  /** Called on a 401 (the relay forgot us); should re-register. Throws if it can't. */
  reregister?: () => Promise<void>;
}

const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => (clearTimeout(t), resolve()), { once: true });
  });

/**
 * The headless provider. Pulls pending work from the relay, authenticates it,
 * and either decides it (auto mode + policy) or parks it in an inbox for the
 * REPL. All human-facing actions (`approve`, `deny`, `revokeConsumer`, …) live here so
 * the REPL stays a thin command layer and tests can drive the daemon directly.
 */
export class Daemon {
  mode: Mode;
  readonly items = new Map<number, Item>();
  private seen = new Set<string>();
  private busy = new Set<number>();
  private counter = 0;
  private grants: Grant[] = [];
  private grantCounter = 0;
  private state: State;
  private lastConfigError?: string;
  private warned = new Set<string>();
  /** Set by run(): aborting it cancels the long-poll and any in-flight GitHub call. */
  private stopSignal?: AbortSignal;
  private published?: string;
  private publicOverride?: boolean;

  constructor(private d: DaemonDeps) {
    this.mode = d.mode ?? "manual";
    const s = d.state.load();
    if (!s) throw new Error("state not initialised (run ensureRegistered first)");
    this.state = s;
  }

  get providerId(): string {
    return this.state.providerId;
  }
  get relayUrl(): string {
    return this.state.relay;
  }
  get consumers(): readonly ConsumerRecord[] {
    return this.state.consumers;
  }

  private nowS(): number {
    return Math.floor((this.d.now?.() ?? Date.now()) / 1000);
  }

  private log(line: string) {
    this.d.log(line);
  }

  private warnOnce(msg: string) {
    if (!this.warned.has(msg)) {
      this.warned.add(msg);
      this.log(`warning: ${msg}`);
    }
  }

  /** Current config, surfacing (once per distinct message) when the file is broken. */
  private loadConfig() {
    const loaded = this.d.config.load();
    if (loaded.error !== this.lastConfigError) {
      this.lastConfigError = loaded.error;
      this.log(
        loaded.error
          ? `config error (decisions fail closed until fixed): ${loaded.error}`
          : "config OK again",
      );
    }
    return loaded;
  }

  /** `fetch` that is cancelled when the daemon is stopped, so quitting never waits on GitHub. */
  private abortable(f: FetchLike | undefined): FetchLike {
    const base = f ?? (globalThis.fetch as FetchLike);
    return (url, init) => {
      const stop = this.stopSignal;
      const signal = stop ? (init?.signal ? AbortSignal.any([init.signal, stop]) : stop) : init?.signal;
      return base(url, { ...init, signal });
    };
  }

  /** Runtime override of the config's `public` (undefined = follow the config). */
  setPublic(v: boolean | undefined) {
    this.publicOverride = v;
  }

  get listed(): boolean {
    return this.publicOverride ?? this.d.config.load().config.public;
  }

  /**
   * Tell the relay what to list (name, kinds, and whether to list at all: the provider's
   * choice alone). Idempotent; re-sent when the config changes or the relay lost us.
   * Only a 401 propagates (that triggers re-registration); other failures are logged once.
   */
  async publishMeta(): Promise<void> {
    if (!this.d.relay.putMeta) return;
    const { config } = this.d.config.load();
    const meta: ProviderMeta = {
      listed: this.publicOverride ?? config.public,
      ...(config.name ? { name: config.name } : {}),
      kinds: Object.values(config.providers).map((p) => ({
        kind: p.type,
        hosts: [p.apiBase ? new URL(p.apiBase).hostname : "github.com"],
      })),
    };
    const key = JSON.stringify(meta);
    if (key === this.published) return;
    try {
      await this.d.relay.putMeta(meta);
      this.published = key;
      this.log(meta.listed ? `listed on the relay as "${meta.name ?? this.providerId}"` : "not listed on the relay");
    } catch (err) {
      if (err instanceof RelayError && err.status === 401) throw err;
      this.warnOnce(`could not publish listing: ${err instanceof Error ? err.message : err}`);
    }
  }

  setMode(mode: Mode) {
    this.mode = mode;
  }

  /* ------------------------------ ingestion ------------------------------ */

  /** One relay fetch (long-polls for `waitSeconds`) + ingestion. */
  async poll(waitSeconds = 0): Promise<void> {
    const pending = await this.d.relay.pending(waitSeconds, this.stopSignal);
    const live = new Set<string>();

    for (const e of pending.enrollments) {
      const key = `enroll:${e.enrollId}`;
      live.add(key);
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      await this.ingestEnrollment(e, key);
    }
    for (const r of pending.requests) {
      const key = `req:${r.signed.mac}`;
      live.add(key);
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      await this.ingestRequest(r, key);
    }

    // Anything no longer pending at the relay expired or was settled elsewhere.
    for (const [n, item] of this.items) {
      if (!live.has(item.key) && !this.busy.has(n)) {
        this.items.delete(n);
        this.log(`#${n} is no longer pending (expired or settled elsewhere)`);
      }
    }
    this.seen = new Set([...this.seen].filter((k) => live.has(k)));
  }

  private async ingestEnrollment(e: PendingEnrollment, key: string) {
    const item: EnrollItem = {
      kind: "enroll",
      n: ++this.counter,
      key,
      enrollId: e.enrollId,
      label: e.label,
      consumerPublicKey: e.publicKey,
      fingerprint: await fingerprint(e.publicKey),
      observedIp: e.observedIp,
      receivedAt: e.receivedAt,
    };
    this.items.set(item.n, item);
    this.log(
      `enrollment #${item.n} from "${item.label}" fingerprint ${item.fingerprint} — compare it with the consumer, then 'approve ${item.n}'`,
    );
    this.d.notify?.(item);
  }

  private async ingestRequest(r: PendingRequest, key: string) {
    const v = await verifyPending(r, this.state.consumers as ConsumerRecord[], this.nowS());
    if (!v.ok) {
      this.log(`dropped request: ${v.reason}`);
      return;
    }
    const { config, error } = this.loadConfig();
    const providers = buildProviders(config, this.d.config, {
      fetch: this.abortable(this.d.fetch),
      warn: (m) => this.warnOnce(m),
    });
    const description = providers[v.request.body.scope.provider]?.describe(v.request.body.scope)
      ?? `${v.request.body.scope.provider} (not configured)`;
    const advice: PolicyDecision = error
      ? {
        action: "ask",
        reason: "config invalid; failing closed",
        trace: [`config invalid (${error}) → ask`],
      }
      : evaluate(
        config.policy,
        { label: v.request.consumer.label, consumerId: v.request.consumer.consumerId },
        v.request.body.scope,
      );
    const steps = [...advice.trace.map((t) => `policy: ${t}`)];
    const who = `"${v.request.consumer.label}" ${description}`;
    const trace = () => steps.map((t) => `    ${t}`).join("\n");

    if (this.mode === "auto" && advice.action !== "ask") {
      steps.push(`mode auto: policy says ${advice.action}, no human involved`);
      if (advice.action === "allow") {
        const outcome = await approve(v.request, providers, this.recorder(v.request));
        await this.d.relay.postOutcome(outcome);
        steps.push(`minted: ${outcome.status}${outcome.status === "error" ? ` (${outcome.detail})` : ""}`);
        this.log(`auto: ${outcome.status} ${who} [${advice.reason}]\n${trace()}`);
      } else {
        await this.d.relay.postOutcome(deny(v.request));
        steps.push("denied");
        this.log(`auto: denied ${who} [${advice.reason}]\n${trace()}`);
      }
      return;
    }
    steps.push(
      this.mode === "auto"
        ? "mode auto: policy says ask → waiting for you"
        : `mode manual: policy is advice only (${advice.action}) → waiting for you`,
    );

    // A live grant (the human said "keep approving this") settles it, unless an
    // explicit policy `deny` rule covers it or the config is currently broken.
    const explicitDeny = advice.action === "deny" && advice.rule !== undefined;
    const grant = error || explicitDeny ? undefined : this.matchingGrant(v.request);
    if (grant) {
      steps.push(`grant #${grant.id} covers it (${this.remaining(grant)} left) → approve`);
      const outcome = await approve(v.request, providers, this.recorder(v.request));
      await this.d.relay.postOutcome(outcome);
      steps.push(`minted: ${outcome.status}${outcome.status === "error" ? ` (${outcome.detail})` : ""}`);
      this.log(
        `grant #${grant.id}: ${outcome.status}${
          outcome.status === "error" ? ` (${outcome.detail})` : ""
        } ${who} (${this.remaining(grant)} left)\n${trace()}`,
      );
      return;
    }
    steps.push(
      error ? "no grant check: config invalid"
        : explicitDeny ? "no grant check: an explicit deny rule matched"
        : "no live grant covers it",
    );

    const item: RequestItem = {
      kind: "request",
      n: ++this.counter,
      key,
      request: v.request,
      description,
      advice,
      steps,
    };
    this.items.set(item.n, item);
    this.log(
      `request #${item.n} ${who} — policy: ${advice.action} (${advice.reason})\n${trace()}`,
    );
    this.d.notify?.(item);
  }

  /* -------------------------------- grants -------------------------------- */

  private pruneGrants() {
    const now = Date.now();
    this.grants = this.grants.filter((g) => g.expiresAt > now);
  }

  private remaining(g: Grant): string {
    const s = Math.max(0, Math.round((g.expiresAt - Date.now()) / 1000));
    return s >= 3600
      ? `${Math.round(s / 360) / 10}h`
      : s >= 60
      ? `${Math.round(s / 60)}m`
      : `${s}s`;
  }

  private matchingGrant(r: VerifiedRequest): Grant | undefined {
    this.pruneGrants();
    const scope = r.body.scope;
    if (scope.provider !== "github-app") return undefined;
    const repo = `${scope.owner}/${scope.repo}`.toLowerCase();
    const wanted = (scope.permissions ?? DEFAULT_GITHUB_PERMISSIONS) as GithubPermissions;
    return this.grants.find((g) =>
      g.consumerId === r.consumer.consumerId && g.provider === scope.provider && g.repo === repo
      && permissionsWithin(wanted, g.permissions as GithubPermissions)
    );
  }

  /** Live grants, for `grants`. */
  listGrants(): readonly (Grant & { left: string })[] {
    this.pruneGrants();
    return this.grants.map((g) => ({ ...g, left: this.remaining(g) }));
  }

  revokeGrant(id: number): string {
    const g = this.grants.find((x) => x.id === id);
    if (!g) throw new Error(`no live grant #${id}`);
    this.grants = this.grants.filter((x) => x !== g);
    return `grant #${id} revoked (${g.label} → ${g.repo})`;
  }

  /* ------------------------- issued-token ledger -------------------------- */

  /** Callback for `approve()`: remember the token so revoking the consumer can kill it. */
  private recorder(req: VerifiedRequest) {
    return (t: { token: string; expiresAt: string }) => {
      const now = Date.now();
      const live = this.state.issued.filter((i) => Date.parse(i.expiresAt) > now);
      const next: State = {
        ...this.state,
        issued: [...live, {
          consumerId: req.consumer.consumerId,
          provider: req.body.scope.provider,
          token: t.token,
          expiresAt: t.expiresAt,
        }],
      };
      this.d.state.save(next);
      this.state = next;
    };
  }

  /* ------------------------------- actions -------------------------------- */

  private claim(n: number): Item {
    const item = this.items.get(n);
    if (!item) throw new Error(`no pending item #${n}`);
    if (this.busy.has(n)) throw new Error(`#${n} is already being handled`);
    this.busy.add(n);
    return item;
  }

  /**
   * Approve item `n`. With `forMs`, also remember it as a grant: later requests from the
   * same consumer for the same repo, asking no more than this one did, are approved
   * automatically until it runs out (requests only; enrollments always need a fresh look).
   */
  async approve(n: number, forMs?: number): Promise<string> {
    const item = this.claim(n);
    try {
      if (forMs !== undefined && item.kind !== "request") {
        throw new Error(
          "only token requests can be approved for a period; enrollments are always one-off",
        );
      }
      if (
        forMs !== undefined && item.kind === "request"
        && item.request.body.scope.provider !== "github-app"
      ) {
        throw new Error(`grants are not supported for ${item.request.body.scope.provider}`);
      }
      if (item.kind === "request") {
        const { config } = this.loadConfig();
        const providers = buildProviders(config, this.d.config, {
          fetch: this.abortable(this.d.fetch),
          warn: (m) => this.warnOnce(m),
        });
        const outcome = await approve(item.request, providers, this.recorder(item.request));
        await this.d.relay.postOutcome(outcome);
        this.items.delete(n);
        let granted = "";
        const scope = item.request.body.scope;
        if (forMs !== undefined && outcome.status === "issued" && scope.provider === "github-app") {
          const g: Grant = {
            id: ++this.grantCounter,
            consumerId: item.request.consumer.consumerId,
            label: item.request.consumer.label,
            provider: scope.provider,
            repo: `${scope.owner}/${scope.repo}`.toLowerCase(),
            permissions: { ...(scope.permissions ?? DEFAULT_GITHUB_PERMISSIONS) },
            expiresAt: Date.now() + forMs,
          };
          this.grants.push(g);
          granted = `; grant #${g.id}: matching requests auto-approved for ${this.remaining(g)}`;
        }
        return outcome.status === "issued"
          ? `#${n} approved: token issued to "${item.request.consumer.label}"${granted}`
          : `#${n} approved but mint failed: ${
            outcome.status === "error" ? outcome.detail : outcome.status
          }`;
      }

      const a = await approveEnrollment(
        {
          providerId: this.state.providerId,
          publicKey: this.state.publicKey,
          privateKey: this.state.privateKey,
        },
        { enrollId: item.enrollId, consumerPublicKey: item.consumerPublicKey },
      );
      // Persist the PSK before telling the relay, so a crash can't leave a
      // registered consumer we hold no key for.
      const consumer: ConsumerRecord = {
        consumerId: a.consumerId,
        psk: a.psk,
        label: item.label,
        enrolledAt: new Date().toISOString(),
      };
      const next: State = { ...this.state, consumers: [...this.state.consumers, consumer] };
      this.d.state.save(next);
      try {
        await this.d.relay.decideEnrollment({
          status: "approved",
          enrollId: item.enrollId,
          consumerId: a.consumerId,
          confirm: a.confirm,
        });
      } catch (err) {
        this.d.state.save(this.state);
        throw err;
      }
      this.state = next;
      this.items.delete(n);
      const stubbed = this.d.config.appendStubRule(item.label);
      return `#${n} enrolled "${item.label}" as ${a.consumerId}`
        + (stubbed
          ? ` (added a stub policy rule for label "${item.label}"; list its repos in the config)`
          : "");
    } finally {
      this.busy.delete(n);
    }
  }

  async deny(n: number): Promise<string> {
    const item = this.claim(n);
    try {
      if (item.kind === "request") {
        await this.d.relay.postOutcome(deny(item.request));
        this.items.delete(n);
        return `#${n} denied`;
      }
      await this.d.relay.decideEnrollment({ status: "denied", enrollId: item.enrollId });
      this.items.delete(n);
      return `#${n} enrollment from "${item.label}" denied`;
    } finally {
      this.busy.delete(n);
    }
  }

  /** Revoke by consumerId or (unique) label: unenroll locally and at the relay. */
  async revokeConsumer(ref: string): Promise<string> {
    const byId = this.state.consumers.filter((w) => w.consumerId === ref);
    const matches = byId.length ? byId : this.state.consumers.filter((w) => w.label === ref);
    if (matches.length === 0) throw new Error(`no consumer matches "${ref}"`);
    if (matches.length > 1) {
      throw new Error(
        `label "${ref}" is ambiguous; use a consumerId: ${
          matches.map((m) => m.consumerId).join(", ")
        }`,
      );
    }
    const consumer = matches[0]!;
    try {
      await this.d.relay.revokeConsumer(consumer.consumerId);
    } catch (err) {
      // 404 = the relay never had it / already revoked; the local removal is what matters.
      if (!(err instanceof Error) || !/\(404\)/.test(err.message)) throw err;
    }
    // Kill the consumer's still-live tokens at the provider (GitHub), best effort.
    const now = Date.now();
    const mine = this.state.issued.filter((i) =>
      i.consumerId === consumer.consumerId && Date.parse(i.expiresAt) > now
    );
    const { config } = this.loadConfig();
    const providers = buildProviders(config, this.d.config, {
      fetch: this.abortable(this.d.fetch),
      warn: (m) => this.warnOnce(m),
    });
    let killed = 0;
    const failed: string[] = [];
    for (const t of mine) {
      const provider = providers[t.provider as keyof typeof providers];
      if (!provider?.revoke) {
        failed.push(`${t.provider}: cannot revoke tokens`);
        continue;
      }
      try {
        await provider.revoke(t.token);
        killed++;
      } catch (err) {
        failed.push(err instanceof Error ? err.message : String(err));
      }
    }
    const next: State = {
      ...this.state,
      consumers: this.state.consumers.filter((w) => w.consumerId !== consumer.consumerId),
      // Drop this consumer's tokens either way (a failed revoke is reported below; there is no retry).
      issued: this.state.issued.filter((i) =>
        i.consumerId !== consumer.consumerId && Date.parse(i.expiresAt) > now
      ),
    };
    this.d.state.save(next);
    this.state = next;
    this.grants = this.grants.filter((g) => g.consumerId !== consumer.consumerId);
    for (const [n, item] of this.items) {
      if (item.kind === "request" && item.request.consumer.consumerId === consumer.consumerId) {
        this.items.delete(n);
      }
    }
    const tokens = mine.length === 0
      ? "no live tokens to revoke"
      : `revoked ${killed}/${mine.length} live token(s) at the provider`
        + (failed.length ? ` (${failed.join("; ")}; any left live until they expire)` : "");
    return `revoked "${consumer.label}" (${consumer.consumerId}); ${tokens}`;
  }

  audit(limit = 10) {
    return this.d.relay.audit(limit);
  }

  /* -------------------------------- loop ---------------------------------- */

  /**
   * Poll until aborted. Never exits on relay trouble: it logs the disconnect once,
   * backs off (a fast-returning relay can't spin us) and logs when it is back.
   * A 401 means the relay lost its database: re-register the same identity.
   */
  async run(signal: AbortSignal, waitSeconds = 25): Promise<void> {
    this.stopSignal = signal;
    let backoff = 1000;
    let down = false;
    while (!signal.aborted) {
      const started = Date.now();
      try {
        await this.publishMeta();
        await this.poll(waitSeconds);
        if (down) this.log("relay reconnected");
        down = false;
        backoff = 1000;
        const took = Date.now() - started;
        if (took < 500) await sleep(500 - took, signal);
      } catch (err) {
        if (signal.aborted) return;
        const why = err instanceof Error ? err.message : String(err);
        if (err instanceof RelayError && err.status === 401 && this.d.reregister) {
          this.log("relay does not know this provider (database reset?); re-registering…");
          try {
            await this.d.reregister();
            this.published = undefined;
            this.log("re-registered with the relay");
            continue;
          } catch (e) {
            this.log(
              `re-registering failed: ${e instanceof Error ? e.message : e} (retrying in ${
                Math.round(backoff / 1000)
              }s)`,
            );
          }
        } else {
          this.log(
            `${down ? "relay still unreachable" : "relay disconnected"}: ${why} (retrying in ${
              Math.round(backoff / 1000)
            }s)`,
          );
        }
        down = true;
        await sleep(backoff, signal);
        backoff = Math.min(backoff * 2, 30_000);
      }
    }
  }
}
