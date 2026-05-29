// Minimal stand-in for W+H, used only by roundtrip.sh to prove the bash WI
// client interoperates with a WebCrypto (JS) approver. It verifies the request
// MAC like H would, then returns an encrypt-then-MAC response the script must
// verify + decrypt. NOT production code.
import { createServer } from "node:http";

const PSK = process.env.PARANOIAC_PSK;
const enc = new TextEncoder();
const b64urlToBytes = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const b64 = (buf) => Buffer.from(buf).toString("base64");

const psk = b64urlToBytes(PSK);
async function hkdf(info) {
  const ikm = await crypto.subtle.importKey("raw", psk, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) },
      ikm,
      256,
    ),
  );
}
async function hmacHex(keyBytes, msg) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}

const kAuth = await hkdf("paranoiac/v1/request-hmac");
const kEnc = await hkdf("paranoiac/v1/response-enc");
const kMac = await hkdf("paranoiac/v1/response-mac");

const responses = new Map();
const readBody = (req) =>
  new Promise((res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => res(b));
  });

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  if (req.method === "POST" && url.pathname === "/request") {
    const { payload, mac } = JSON.parse(await readBody(req));
    if ((await hmacHex(kAuth, payload)) !== mac) {
      res.writeHead(401).end("bad mac");
      return;
    }
    const body = JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString());
    // "approve" + "mint": encrypt-then-MAC a fake token to the WI.
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const pt = enc.encode(JSON.stringify({
      token: "ghs_TESTTOKEN_" + body.scope.repo,
      expiresAt: "2026-06-01T13:00:00.000Z",
      requestId: body.requestId,
    }));
    const ek = await crypto.subtle.importKey("raw", kEnc, { name: "AES-CBC" }, false, ["encrypt"]);
    const ctBuf = await crypto.subtle.encrypt({ name: "AES-CBC", iv }, ek, pt);
    const ivB64 = b64(iv), ctB64 = b64(ctBuf);
    const tag = await hmacHex(kMac, `${ivB64}.${ctB64}.${body.requestId}.${body.wiId}`);
    responses.set(body.requestId, {
      status: "issued",
      wiId: body.wiId,
      requestId: body.requestId,
      response: { iv: ivB64, ciphertext: ctB64, tag },
    });
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ accepted: true }));
    return;
  }
  if (req.method === "GET" && url.pathname === "/response") {
    const out = responses.get(url.searchParams.get("requestId"));
    if (!out) {
      res.writeHead(202, { "content-type": "application/json" }).end(JSON.stringify({ status: "pending" }));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(out));
    return;
  }
  res.writeHead(404).end();
});

server.listen(Number(process.env.PORT), () => process.stdout.write("ready\n"));
