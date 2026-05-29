/**
 * WebAuthn + PRF wrapper (device-only — needs a real authenticator; not
 * headless-testable). The passkey gates and unlocks the vault: its PRF output
 * (a stable secret derived from a fixed salt) feeds HKDF to the vault key.
 *
 * v0.1 requires PRF. If the platform doesn't support it, enrollment is refused
 * (fork J) — no password fallback.
 */

/** Fixed PRF evaluation salt (any byte string; must be stable across unlocks). */
const PRF_SALT = new Uint8Array(new TextEncoder().encode("paranoiac/v1/prf-salt"));

interface PrfResults {
  prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
}

function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(n));
}

export class PrfUnsupportedError extends Error {
  constructor() {
    super(
      "This device/browser doesn't support the WebAuthn PRF extension, which paranoiac requires. "
        + "Use iOS/iPadOS 18+ Safari, Android Chrome, or desktop Chrome/Edge with a platform authenticator or security key.",
    );
    this.name = "PrfUnsupportedError";
  }
}

/**
 * Register a new passkey and obtain its PRF output in one enrollment ceremony.
 * Throws PrfUnsupportedError if PRF isn't available.
 */
export async function enrollPasskey(): Promise<
  { credentialId: Uint8Array; prfOutput: ArrayBuffer }
> {
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { name: "paranoiac", id: location.hostname },
      user: { id: randomBytes(16), name: "paranoiac-vault", displayName: "paranoiac vault" },
      challenge: randomBytes(32),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      extensions: { prf: {} } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("passkey creation was cancelled");

  const ext = cred.getClientExtensionResults() as PrfResults;
  if (!ext.prf?.enabled) throw new PrfUnsupportedError();

  const credentialId = new Uint8Array(cred.rawId);
  // Some platforms don't return PRF output at create() time; fetch it via an
  // immediate assertion so enrollment always yields a usable key.
  const prfOutput = await getPrfOutput(credentialId);
  return { credentialId, prfOutput };
}

/** Run an assertion against the enrolled credential and return its PRF output. */
export async function getPrfOutput(credentialId: Uint8Array<ArrayBuffer>): Promise<ArrayBuffer> {
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      allowCredentials: [{ type: "public-key", id: credentialId }],
      userVerification: "required",
      extensions: { prf: { eval: { first: PRF_SALT } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!assertion) throw new Error("passkey assertion was cancelled");

  const ext = assertion.getClientExtensionResults() as PrfResults;
  const first = ext.prf?.results?.first;
  if (!first) throw new PrfUnsupportedError();
  return first;
}

/** Quick capability probe (best-effort; the real check is at enrollment). */
export function webauthnAvailable(): boolean {
  return typeof navigator !== "undefined"
    && !!navigator.credentials
    && typeof PublicKeyCredential !== "undefined";
}
