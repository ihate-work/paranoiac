import type { VaultBox } from "./crypto";

/**
 * IndexedDB persistence for the encrypted vault (device-only; not
 * headless-testable). Stores the AES-GCM box plus the two values needed to
 * re-derive the key before decryption: the per-install HKDF salt and the
 * passkey credential id. None of these are secret on their own.
 */

export interface StoredVault {
  box: VaultBox;
  /** base64 of the per-install HKDF salt (32 bytes). */
  salt: string;
  /** base64 of the WebAuthn credential id used to unlock. */
  credentialId: string;
}

const DB_NAME = "paranoiac";
const STORE = "vault";
const KEY = "current";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx<T>(
  mode: IDBTransactionMode,
  fn: (s: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await openDb();
  try {
    return await new Promise<T>((resolve, reject) => {
      const req = fn(db.transaction(STORE, mode).objectStore(STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export function saveVault(v: StoredVault): Promise<IDBValidKey> {
  return tx("readwrite", (s) => s.put(v, KEY));
}

export async function loadVault(): Promise<StoredVault | undefined> {
  return (await tx<StoredVault | undefined>("readonly", (s) => s.get(KEY))) ?? undefined;
}

export async function hasVault(): Promise<boolean> {
  return (await loadVault()) !== undefined;
}

export function clearVault(): Promise<undefined> {
  return tx("readwrite", (s) => s.delete(KEY)) as Promise<undefined>;
}
