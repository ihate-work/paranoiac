import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { type Daemon, type Item, type Mode, parseDuration } from "./daemon";

const HELP = `commands:
  ls                     pending requests and enrollments
  show <n>               details of one item
  public [on|off]      list this provider on the relay so "paranoiac register --relay URL" finds it (default: off)
  approve <n> | a <n>    approve (enrollment: only after comparing the fingerprint!)
  approve <n> for 30m    approve a request and keep approving the same consumer/repo
                         (no more permissions) for 30m / 2h (max 24h); see: grants
  grants                 live grants;   grants revoke <g>
  deny <n>    | d <n>    deny
  mode [auto|manual]     show or switch mode (auto = policy decides; manual = you do)
  consumer               enrolled consumers;   consumer revoke <consumerId|label>
  audit [n]              recent outcomes recorded by the relay
  policy                 the current policy rules
  info                   provider id + how to enroll a consumer
  help | quit | exit     (Ctrl-D / Ctrl-C also quit at a terminal)`;

const ago = (s: number) => {
  const d = Math.max(0, Math.floor(Date.now() / 1000) - s);
  return d < 90 ? `${d}s ago` : `${Math.round(d / 60)}m ago`;
};

export function describeItem(item: Item): string {
  if (item.kind === "enroll") {
    return `#${item.n} enroll   "${item.label}"  fingerprint ${item.fingerprint}  ${
      ago(item.receivedAt)
    }`;
  }
  const r = item.request;
  return `#${item.n} request  "${r.consumer.label}"  ${item.description}  policy:${item.advice.action}  ${
    ago(r.receivedAt)
  }`;
}

function detail(item: Item): string {
  if (item.kind === "enroll") {
    return [
      `#${item.n} enrollment request`,
      `  label        ${item.label}`,
      `  fingerprint  ${item.fingerprint}   <- must equal what the consumer printed`,
      `  source ip    ${item.observedIp ?? "?"} (relay-asserted)`,
      `  received     ${ago(item.receivedAt)}`,
    ].join("\n");
  }
  const r = item.request;
  return [
    `#${item.n} token request`,
    `  consumer     "${r.consumer.label}" (${r.consumer.consumerId})`,
    `  scope        ${item.description}`,
    `  reason       ${r.body.reason ?? "(none given)"}`,
    `  policy       ${item.advice.action} — ${item.advice.reason}`,
    `  steps`,
    ...item.steps.map((t) => `    ${t}`),
    `  source ip    ${r.observedIp ?? "?"} (relay-asserted)`,
    `  issued       ${ago(r.body.issuedAt)}`,
  ].join("\n");
}

export interface ReplIO {
  input: Readable;
  output: Writable;
}

/** Thin readline command layer over the Daemon. Resolves from `start()` when closed. */
export class Repl {
  private rl;
  private tty: boolean;

  constructor(
    private daemon: Daemon,
    private io: ReplIO,
    private loadPolicy: () => { policy: unknown },
  ) {
    this.tty = Boolean((io.output as { isTTY?: boolean }).isTTY);
    this.rl = createInterface({ input: io.input, output: io.output, terminal: this.tty });
    // In a terminal readline swallows Ctrl-C (raw mode), so it has to quit explicitly.
    this.rl.on("SIGINT", () => {
      this.quit = true;
      this.rl.close();
    });
    this.updatePrompt();
  }

  private updatePrompt() {
    this.rl.setPrompt(`provider[${this.daemon.mode}]> `);
  }

  /** Print above the prompt without mangling a half-typed line. */
  print(line: string) {
    if (this.tty) this.io.output.write("\r\x1b[K");
    this.io.output.write(line + "\n");
    if (this.tty) this.rl.prompt(true);
  }

  /** Ring the terminal bell when a human is needed. */
  bell() {
    if (this.tty) this.io.output.write("\x07");
  }

  /** `true` once the user typed quit (vs. input simply ending). */
  quit = false;

  async start(): Promise<void> {
    this.rl.prompt();
    for await (const line of this.rl) {
      try {
        const keepGoing = await this.exec(line.trim());
        if (!keepGoing) {
          this.quit = true;
          break;
        }
      } catch (err) {
        this.print(`error: ${err instanceof Error ? err.message : err}`);
      }
      this.updatePrompt();
      this.rl.prompt();
    }
    this.rl.close();
    // Ctrl-D at a terminal means quit. Input that just ends (stdin is /dev/null under a
    // supervisor) must not stop the daemon, so only a human at a tty gets this.
    if (this.tty) this.quit = true;
  }

  close() {
    this.rl.close();
  }

  private num(s: string | undefined): number {
    const n = Number((s ?? "").replace(/^#/, ""));
    if (!Number.isInteger(n) || n <= 0) {
      throw new Error(`expected an item number, got "${s ?? ""}"`);
    }
    return n;
  }

  /** Returns false to quit. */
  async exec(line: string): Promise<boolean> {
    const [cmd = "", ...args] = line.split(/\s+/).filter(Boolean);
    const out = (s: string) => this.print(s);

    switch (cmd) {
      case "":
        return true;
      case "help":
      case "?":
        out(HELP);
        return true;
      case "quit":
      case "exit":
        return false;
      case "ls": {
        const items = [...this.daemon.items.values()];
        out(items.length ? items.map(describeItem).join("\n") : "(nothing pending)");
        return true;
      }
      case "show": {
        const item = this.daemon.items.get(this.num(args[0]));
        out(item ? detail(item) : `no pending item ${args[0]}`);
        return true;
      }
      case "approve":
      case "a": {
        // `approve 3 for 30m` (or `a 3 30m`); several numbers may precede the duration.
        const forAt = args.indexOf("for");
        const durArg = forAt >= 0
          ? args[forAt + 1]
          : /^\d+[smh]$/.test(args.at(-1) ?? "")
          ? args.at(-1)
          : undefined;
        if (forAt >= 0 && !durArg) throw new Error("usage: approve <n> for <30m|2h>");
        const nums = args.filter((a, i) =>
          a !== "for" && !(forAt >= 0 ? i === forAt + 1 : a === durArg)
        );
        const forMs = durArg ? parseDuration(durArg) : undefined;
        for (const a of nums.length ? nums : [""]) {
          out(await this.daemon.approve(this.num(a), forMs));
        }
        return true;
      }
      case "grants": {
        if (args[0] === "revoke") {
          if (!args[1]) throw new Error("usage: grants revoke <g>");
          out(this.daemon.revokeGrant(this.num(args[1])));
          return true;
        }
        const gs = this.daemon.listGrants();
        out(
          gs.length
            ? gs.map((g) =>
              `#${g.id}  "${g.label}" → ${g.repo}  ${
                Object.entries(g.permissions).map(([k, v]) => `${k}=${v}`).join(",")
              }  ${g.left} left`
            ).join("\n")
            : "(no live grants)",
        );
        return true;
      }
      case "deny":
      case "d":
        for (const a of args.length ? args : [""]) out(await this.daemon.deny(this.num(a)));
        return true;
      case "public": {
        if (args[0]) {
          if (args[0] !== "on" && args[0] !== "off") throw new Error("usage: public [on|off]");
          this.daemon.setPublic(args[0] === "on");
          await this.daemon.publishMeta();
        }
        out(
          this.daemon.listed
            ? "public: ON (listed on the relay; anyone who can reach it can see the name and kinds)"
            : "public: off (reachable only by provider id)",
        );
        return true;
      }
      case "mode": {
        if (args[0]) {
          if (args[0] !== "auto" && args[0] !== "manual") {
            throw new Error("mode must be auto or manual");
          }
          this.daemon.setMode(args[0] as Mode);
          if (args[0] === "auto") {
            out(
              "AUTO MODE: requests the policy allows are minted with NO human approval. Enrollments still need you.",
            );
          }
        }
        out(`mode: ${this.daemon.mode}`);
        return true;
      }
      case "consumer": {
        if (args[0] === "revoke") {
          if (!args[1]) throw new Error("usage: consumer revoke <consumerId|label>");
          out(await this.daemon.revokeConsumer(args[1]));
          return true;
        }
        const consumers = this.daemon.consumers;
        out(
          consumers.length
            ? consumers.map((w) => `${w.consumerId}  "${w.label}"  enrolled ${w.enrolledAt ?? "?"}`)
              .join("\n")
            : "(no consumers enrolled)",
        );
        return true;
      }
      case "audit": {
        const rows = await this.daemon.audit(args[0] ? this.num(args[0]) : 10);
        out(
          rows.length
            ? rows.map((r) =>
              `${r.createdAt}  ${r.outcome.padEnd(6)} "${
                r.label ?? r.consumerId
              }"  ${r.scope.provider} ${r.scope.owner}/${r.scope.repo}${
                r.detail ? `  ${r.detail}` : ""
              }`
            ).join("\n")
            : "(no audit rows)",
        );
        return true;
      }
      case "policy": {
        const { policy } = this.loadPolicy();
        out(JSON.stringify(policy, null, 2));
        return true;
      }
      case "info":
        out(
          `provider id: ${this.daemon.providerId}\nrelay:       ${this.daemon.relayUrl}\n`
            + `enroll a consumer:\n  paranoiac register --relay ${this.daemon.relayUrl} --provider ${this.daemon.providerId} --label NAME`,
        );
        return true;
      default:
        out(`unknown command "${cmd}" (try help)`);
        return true;
    }
  }
}
