import type { PendingRequest, ReceiptEntry, WalletIdentity, WalletPass } from "./types";

const DB_NAME = "mandate-wallet-db";
const DB_VERSION = 1;

const STORE_META = "meta";
const STORE_KEYS = "keys";
const STORE_PASSES = "passes";
const STORE_REQUESTS = "requests";
const STORE_RECEIPTS = "receipts";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META);
      }
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS);
      }
      if (!db.objectStoreNames.contains(STORE_PASSES)) {
        db.createObjectStore(STORE_PASSES, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_REQUESTS)) {
        db.createObjectStore(STORE_REQUESTS, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_RECEIPTS)) {
        db.createObjectStore(STORE_RECEIPTS, { keyPath: "index" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB"));
  });
}

async function withStore<T>(
  storeName: string,
  mode: IDBTransactionMode,
  fn: (store: IDBObjectStore) => IDBRequest<T>
): Promise<T> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const store = tx.objectStore(storeName);
    const req = fn(store);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB request failed"));
    tx.oncomplete = () => db.close();
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error("IndexedDB transaction failed"));
    };
  });
}

export async function getMeta<T>(key: string): Promise<T | null> {
  const result = await withStore<T | undefined>(STORE_META, "readonly", (s) => s.get(key));
  return result === undefined ? null : result;
}

export async function setMeta<T>(key: string, value: T): Promise<void> {
  await withStore(STORE_META, "readwrite", (s) => s.put(value, key));
}

export async function saveIdentityKeyPair(keyPair: CryptoKeyPair): Promise<void> {
  await withStore(STORE_KEYS, "readwrite", (s) => s.put(keyPair, "primary-ecdsa-p256"));
}

export async function loadIdentityKeyPair(): Promise<CryptoKeyPair | null> {
  const kp = await withStore<CryptoKeyPair | undefined>(STORE_KEYS, "readonly", (s) =>
    s.get("primary-ecdsa-p256")
  );
  return kp ?? null;
}

export async function getIdentity(): Promise<WalletIdentity | null> {
  return getMeta<WalletIdentity>("identity");
}

export async function saveIdentity(identity: WalletIdentity): Promise<void> {
  await setMeta("identity", identity);
}

export async function getOnboardingDone(): Promise<boolean> {
  return (await getMeta<boolean>("onboarding_done")) === true;
}

export async function setOnboardingDone(done: boolean): Promise<void> {
  await setMeta("onboarding_done", done);
}

export async function getAllPasses(): Promise<WalletPass[]> {
  const items = await withStore<WalletPass[]>(STORE_PASSES, "readonly", (s) => s.getAll());
  return items.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
}

export async function putPass(pass: WalletPass): Promise<void> {
  await withStore(STORE_PASSES, "readwrite", (s) => s.put(pass));
}

export async function deletePass(passId: string): Promise<void> {
  await withStore(STORE_PASSES, "readwrite", (s) => s.delete(passId));
}

export async function getAllRequests(): Promise<PendingRequest[]> {
  const items = await withStore<PendingRequest[]>(STORE_REQUESTS, "readonly", (s) => s.getAll());
  return items.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
}

export async function putRequest(request: PendingRequest): Promise<void> {
  await withStore(STORE_REQUESTS, "readwrite", (s) => s.put(request));
}

export async function clearRequests(): Promise<void> {
  await withStore(STORE_REQUESTS, "readwrite", (s) => s.clear());
}

export async function getAllReceipts(): Promise<ReceiptEntry[]> {
  const items = await withStore<ReceiptEntry[]>(STORE_RECEIPTS, "readonly", (s) => s.getAll());
  return items.sort((a, b) => a.index - b.index);
}

export async function putReceipt(receipt: ReceiptEntry): Promise<void> {
  await withStore(STORE_RECEIPTS, "readwrite", (s) => s.put(receipt));
}

export async function replaceImportedData(passes: WalletPass[], receipts: ReceiptEntry[]): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction([STORE_PASSES, STORE_RECEIPTS], "readwrite");
    const passStore = tx.objectStore(STORE_PASSES);
    const receiptStore = tx.objectStore(STORE_RECEIPTS);
    passStore.clear();
    receiptStore.clear();
    for (const p of passes) passStore.put(p);
    for (const r of receipts) receiptStore.put(r);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error("Import failed"));
    };
  });
}

export async function resetAllWalletData(): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(
      [STORE_META, STORE_KEYS, STORE_PASSES, STORE_REQUESTS, STORE_RECEIPTS],
      "readwrite"
    );
    tx.objectStore(STORE_META).clear();
    tx.objectStore(STORE_KEYS).clear();
    tx.objectStore(STORE_PASSES).clear();
    tx.objectStore(STORE_REQUESTS).clear();
    tx.objectStore(STORE_RECEIPTS).clear();
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error("Reset failed"));
    };
  });
}
