import {
  b64decode,
  b64encode,
  decryptVault,
  deriveVaultKey,
  encryptVault,
  importAppKey,
} from "./crypto";
import { emptyVault, type Vault } from "./flow";
import { loadVault, saveVault } from "./store";
import { enrollPasskey, getPrfOutput } from "./webauthn";

/**
 * Ties WebAuthn (PRF) + IndexedDB + the crypto core into the vault lifecycle
 * (device-only; not headless-testable). The derived AES key is kept in memory
 * for the session so adding/revoking a WI re-encrypts without another passkey
 * tap; minting still requires a fresh tap because unlock() is what produces it.
 */
export interface Session {
  vault: Vault;
  key: CryptoKey;
  credentialId: Uint8Array;
  installSalt: Uint8Array;
}

async function persist(s: Session): Promise<void> {
  const box = await encryptVault(s.key, s.vault);
  await saveVault({ box, salt: b64encode(s.installSalt), credentialId: b64encode(s.credentialId) });
}

/** First-run: validate the PEM, register a passkey, write the encrypted vault. */
export async function enroll(pem: string, appId: string): Promise<Session> {
  await importAppKey(pem); // fail fast if the PEM is unusable
  const { credentialId, prfOutput } = await enrollPasskey();
  const installSalt = crypto.getRandomValues(new Uint8Array(32));
  const key = await deriveVaultKey(prfOutput, installSalt);
  const session: Session = { vault: emptyVault(pem, appId), key, credentialId, installSalt };
  await persist(session);
  return session;
}

/** Unlock the on-device vault with a passkey tap. */
export async function unlock(): Promise<Session> {
  const stored = await loadVault();
  if (!stored) throw new Error("no vault is enrolled on this device");
  const credentialId = b64decode(stored.credentialId);
  const installSalt = b64decode(stored.salt);
  const prfOutput = await getPrfOutput(credentialId);
  const key = await deriveVaultKey(prfOutput, installSalt);
  const vault = await decryptVault<Vault>(key, stored.box);
  return { vault, key, credentialId, installSalt };
}

/** Replace the vault contents and re-encrypt (no extra passkey tap needed). */
export async function updateVault(s: Session, mutate: (v: Vault) => void): Promise<Session> {
  mutate(s.vault);
  await persist(s);
  return s;
}
