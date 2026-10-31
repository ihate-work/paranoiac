/** Byte/text encodings shared by the core. Browser-safe (atob/btoa, no Buffer). */

const te = new TextEncoder();

/**
 * Fresh ArrayBuffer-backed copy. DOM `BufferSource` excludes SharedArrayBuffer,
 * so a bare `Uint8Array<ArrayBufferLike>` isn't assignable at WebCrypto call
 * sites; copying into a known ArrayBuffer-backed view satisfies the types.
 */
export function ab(b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(b.byteLength);
  out.set(b);
  return out;
}

export function utf8(s: string): Uint8Array<ArrayBuffer> {
  return ab(te.encode(s));
}

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export function b64encode(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

export function b64decode(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64urlEncode(b: Uint8Array): string {
  return b64encode(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  return b64decode(b64.padEnd(Math.ceil(b64.length / 4) * 4, "="));
}

/** Constant-time-ish compare of two equal-width strings (hex MACs). */
export function macEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
