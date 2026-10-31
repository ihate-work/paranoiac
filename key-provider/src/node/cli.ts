import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { ProviderRelay } from "../index";
import { ConfigSource } from "./config";
import { Daemon, type Mode } from "./daemon";
import { Repl } from "./repl";
import { ensureRegistered, StateStore } from "./state";

const USAGE =
  `key-provider — headless paranoiac key provider (spike; see doc/milestone-v0.2-key-provider.md)

usage: key-provider [run] --config key-provider.yaml [--mode auto|manual] [--no-repl]

  --config   YAML config (relay, state, providers, policy). Re-read on every decision.
  --mode     manual (default) | auto. In auto mode the policy mints with no human.
  --no-repl  don't read stdin (for running under a supervisor)
`;

export async function main(
  argv: string[],
  io = { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr },
) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      config: { type: "string", short: "c" },
      mode: { type: "string", short: "m" },
      "no-repl": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) {
    io.stdout.write(USAGE);
    return 0;
  }
  if ((positionals[0] ?? "run") !== "run") {
    io.stderr.write(`unknown command ${positionals[0]}\n${USAGE}`);
    return 2;
  }
  if (!values.config) {
    io.stderr.write(`--config is required\n${USAGE}`);
    return 2;
  }
  if (values.mode && values.mode !== "auto" && values.mode !== "manual") {
    io.stderr.write(`--mode must be auto or manual\n`);
    return 2;
  }

  // `pnpm start` runs from the package dir; resolve relative paths from where the user typed the command.
  const source = new ConfigSource(resolve(process.env.INIT_CWD ?? process.cwd(), values.config));
  const { config } = source.load();
  const store = new StateStore(source.statePath(config));
  if (Object.keys(config.providers).length === 0) {
    io.stderr.write(
      "key-provider: warning: no provider configured under `providers:`; every request will fail\n",
    );
  }
  let registered;
  try {
    registered = await ensureRegistered(store, config.relay);
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    const cause = err instanceof Error && err.cause instanceof Error
      ? ` (${err.cause.message})`
      : "";
    io.stderr.write(
      `key-provider: cannot reach the relay at ${config.relay}: ${why}${cause}\n`
        + `key-provider: is it running? (make api)\n`,
    );
    return 1;
  }
  const { state, created } = registered;

  const mode = (values.mode as Mode | undefined) ?? config.mode;
  const abort = new AbortController();
  const useRepl = !values["no-repl"];

  let repl: Repl | undefined;
  const log = (line: string) => (repl ? repl.print(line) : io.stdout.write(line + "\n"));
  const daemon = new Daemon({
    state: store,
    relay: new ProviderRelay(config.relay, state.pullToken),
    config: source,
    log,
    notify: () => repl?.bell(),
    mode,
  });

  io.stdout.write(
    `key-provider ${created ? "registered" : "resumed"}: provider id ${state.providerId}\n`
      + `relay ${config.relay} | state ${store.path} | ${state.consumers.length} consumer(s)\n`
      + `enroll a consumer:  cmiw enroll --relay ${config.relay} --provider ${state.providerId} --label NAME\n`,
  );
  if (mode === "auto") {
    io.stdout.write(
      "\n!! AUTO MODE: requests the policy allows are minted with NO human approval.\n"
        + "!! The App private key is read from a plaintext file. Enrollments still need you.\n\n",
    );
  }

  process.once("SIGINT", () => abort.abort());
  process.once("SIGTERM", () => abort.abort());
  const loop = daemon.run(abort.signal);

  if (useRepl) {
    repl = new Repl(daemon, { input: io.stdin, output: io.stdout }, () => source.load().config);
    abort.signal.addEventListener("abort", () => repl?.close(), { once: true });
    await repl.start();
    // Input ended without `quit` (e.g. stdin is /dev/null under a supervisor):
    // keep serving in the background instead of exiting.
    if (!repl.quit && !abort.signal.aborted) await loop;
    abort.abort();
  } else {
    await loop;
  }
  await loop;
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      process.stderr.write(`key-provider: ${err instanceof Error ? err.message : err}\n`);
      process.exit(1);
    },
  );
}
