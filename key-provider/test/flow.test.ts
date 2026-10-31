import { expect, test } from "vitest";
import {
  approve,
  createGithubAppProvider,
  deny,
  deriveConsumerKeys,
  openResponse,
  type ProviderRegistry,
  verifyPending,
} from "../src";
import { fakeGithub, genRsa, makeConsumer, signedRequest } from "./helpers";

const NOW = () => Math.floor(Date.now() / 1000);

async function setup() {
  const rsa = genRsa();
  const gh = fakeGithub(rsa.publicKeyPem, "42", { "acme/widgets": 7 });
  const providers: ProviderRegistry = {
    "github-app": createGithubAppProvider({
      appId: "42",
      readPrivateKey: () => rsa.privateKeyPem,
      fetch: gh.fetch,
    }),
  };
  const consumer = await makeConsumer("ci");
  return { providers, gh, consumer };
}

test("verifyPending accepts a good request and exposes the decoded body", async () => {
  const { consumer } = await setup();
  const { signed } = await signedRequest(consumer);
  const v = await verifyPending({ signed, receivedAt: NOW(), observedIp: "1.2.3.4" }, [consumer]);
  expect(v.ok && v.request.body.scope).toMatchObject({ owner: "acme", repo: "widgets" });
  expect(v.ok && v.request.observedIp).toBe("1.2.3.4");
});

test("verifyPending drops unknown consumers, bad MACs, junk and stale/future requests", async () => {
  const { consumer } = await setup();
  const other = await makeConsumer("other");
  const good = await signedRequest(consumer);
  const p = (signed: any) => ({ signed, receivedAt: NOW() });

  expect(await verifyPending(p((await signedRequest(other)).signed), [consumer])).toMatchObject({
    ok: false,
    reason: /unknown consumer/,
  });
  expect(await verifyPending(p({ ...good.signed, mac: "0".repeat(64) }), [consumer])).toMatchObject(
    {
      ok: false,
      reason: /bad MAC/,
    },
  );
  expect(await verifyPending(p({ payload: "###", mac: "0".repeat(64) }), [consumer])).toMatchObject(
    {
      ok: false,
      reason: /undecodable/,
    },
  );
  const stale = await signedRequest(consumer, undefined, { issuedAt: NOW() - 400 });
  expect(await verifyPending(p(stale.signed), [consumer])).toMatchObject({
    ok: false,
    reason: /stale/,
  });
  const future = await signedRequest(consumer, undefined, { issuedAt: NOW() + 120 });
  expect(await verifyPending(p(future.signed), [consumer])).toMatchObject({
    ok: false,
    reason: /stale/,
  });
});

test("scope tampering by a relay breaks the MAC", async () => {
  const { consumer } = await setup();
  const { body, signed } = await signedRequest(consumer);
  const forged = { ...body, scope: { ...body.scope, repo: "secrets" } };
  const payload = Buffer.from(JSON.stringify(forged)).toString("base64url");
  expect(
    await verifyPending({ signed: { payload, mac: signed.mac }, receivedAt: NOW() }, [consumer]),
  )
    .toMatchObject({ ok: false });
});

test("approve mints at GitHub with a verified JWT and seals the token to the consumer only", async () => {
  const { providers, gh, consumer } = await setup();
  const { signed } = await signedRequest(consumer);
  const v = await verifyPending({ signed, receivedAt: NOW() }, [consumer]);
  if (!v.ok) throw new Error(v.reason);

  const out = await approve(v.request, providers);
  if (out.status !== "issued") throw new Error(JSON.stringify(out));
  expect(gh.calls.map((c) => `${c.method} ${c.url}`)).toEqual([
    "GET /repos/acme/widgets/installation",
    "POST /app/installations/7/access_tokens",
  ]);
  expect(gh.calls[1]!.body).toEqual({
    repositories: ["widgets"],
    permissions: { contents: "read" },
  });

  const plain = await openResponse<any>(
    await deriveConsumerKeys(consumer.psk),
    out.response,
    v.request.body.requestId,
    consumer.consumerId,
  );
  expect(plain.token).toBe("ghs_fake_widgets_contents");
  expect(plain.requestId).toBe(v.request.body.requestId);
  // another consumer's keys cannot open it
  const stranger = await makeConsumer();
  await expect(
    openResponse(
      await deriveConsumerKeys(stranger.psk),
      out.response,
      v.request.body.requestId,
      consumer.consumerId,
    ),
  ).rejects.toThrow();
});

test("requested permissions are passed through", async () => {
  const { providers, gh, consumer } = await setup();
  const { signed } = await signedRequest(consumer, {
    provider: "github-app",
    owner: "acme",
    repo: "widgets",
    permissions: { contents: "write", issues: "read" },
  });
  const v = await verifyPending({ signed, receivedAt: NOW() }, [consumer]);
  if (!v.ok) throw new Error(v.reason);
  await approve(v.request, providers);
  expect(gh.calls[1]!.body.permissions).toEqual({ contents: "write", issues: "read" });
});

test("a GitHub failure becomes an `error` outcome (not a throw, not a silent timeout)", async () => {
  const { providers, consumer } = await setup();
  const { signed } = await signedRequest(consumer, {
    provider: "github-app",
    owner: "acme",
    repo: "not-installed",
  });
  const v = await verifyPending({ signed, receivedAt: NOW() }, [consumer]);
  if (!v.ok) throw new Error(v.reason);
  expect(await approve(v.request, providers)).toMatchObject({
    status: "error",
    detail: "installation lookup failed (404)",
  });
});

test("an unconfigured provider is an error outcome; deny yields a denied outcome", async () => {
  const { consumer } = await setup();
  const { signed } = await signedRequest(consumer);
  const v = await verifyPending({ signed, receivedAt: NOW() }, [consumer]);
  if (!v.ok) throw new Error(v.reason);
  expect(await approve(v.request, {})).toMatchObject({ status: "error", detail: /not configured/ });
  expect(deny(v.request)).toMatchObject({ status: "denied", consumerId: consumer.consumerId });
});

test("the private key is re-read on every mint (rotation needs no restart)", async () => {
  const a = genRsa();
  const b = genRsa();
  let current = a;
  const gh = fakeGithub(a.publicKeyPem, "42", { "acme/widgets": 7 });
  const provider = createGithubAppProvider({
    appId: "42",
    readPrivateKey: () => current.privateKeyPem,
    fetch: gh.fetch,
  });
  const scope = { provider: "github-app", owner: "acme", repo: "widgets" } as const;
  await expect(provider.mint(scope)).resolves.toBeTruthy();
  current = b; // key file replaced with one GitHub doesn't know
  await expect(provider.mint(scope)).rejects.toThrow(/401/);
});
