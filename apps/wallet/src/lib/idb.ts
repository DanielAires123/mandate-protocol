import type {
  DataSpace,
  PendingRequest,
  ReceiptEntry,
  WalletIdentity,
  WalletPass,
} from "./types";

export const REAL_DB_NAME = "mandate-wallet-db";
export const PRACTICE_DB_NAME = "mandate-wallet-practice-db";
const DB_VERSION = 1;

const STORE_META = "meta";
const STORE_KEYS = "keys";
const STORE_PASSES = "passes";
const STORE_REQUESTS = "requests";
const STORE_RECEIPTS = "receipts";

function dbNameFor(space: DataSpace): string {
  return space === "practice" ? PRACTICE_DB_NAME : REAL_DB_NAME;
}

function openDb(space: DataSpace = "real"): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(dbNameFor(space), DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META, { keyPath: "key" });
      }
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS, { keyPath: "key" });
      }
      if (!db.objectStoreNames.contains(STORE_PASSES)) {
        db.createObjectStore(STORE_PASSES, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_REQUESTS)) {
        db.createObjectStore(STORE_REQUESTS, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_RECEIPTS)) {
        db.createObjectStore(STORE_RECEIPTS, { keyPath: "receipt_id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB"));
  });
}

async function withStore<T>(
  storeName: string,
  mode: IDBTransactionMode,
  fn: (store: IDBObjectStore) => IDBRequest<T>,
  space: DataSpace = "real"
): Promise<T> {
  const db = await openDb(space);
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const store = tx.objectStore(storeName);
    const req = fn(store);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB operation failed"));
    tx.oncomplete = () => db.close();
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error("IndexedDB transaction failed"));
    };
  });
}

// Identity & onboarding always live in the primary real DB so device keys are never duplicated
export async function getIdentity(): Promise<WalletIdentity | null> {
  const row = await withStore<{ key: string; value: WalletIdentity } | undefined>(
    STORE_META,
    "readonly",
    (s) => s.get("identity"),
    "real"
  );
  return row?.value ?? null;
}

export async function saveIdentity(identity: WalletIdentity): Promise<void> {
  await withStore(STORE_META, "readwrite", (s) => s.put({ key: "identity", value: identity }), "real");
}

export async function getOnboardingDone(): Promise<boolean> {
  const row = await withStore<{ key: string; value: boolean } | undefined>(
    STORE_META,
    "readonly",
    (s) => s.get("onboarding_done"),
    "real"
  );
  return Boolean(row?.value);
}

export async function setOnboardingDone(done: boolean): Promise<void> {
  await withStore(STORE_META, "readwrite", (s) => s.put({ key: "onboarding_done", value: done }), "real");
}

export async function getPracticeSeeded(): Promise<boolean> {
  const row = await withStore<{ key: string; value: boolean } | undefined>(
    STORE_META,
    "readonly",
    (s) => s.get("practice_seeded"),
    "practice"
  );
  return Boolean(row?.value);
}

export async function setPracticeSeeded(seeded: boolean): Promise<void> {
  await withStore(STORE_META, "readwrite", (s) => s.put({ key: "practice_seeded", value: seeded }), "practice");
}

export async function getIdentityKeyPair(): Promise<CryptoKeyPair | null> {
  const row = await withStore<{ key: string; value: CryptoKeyPair } | undefined>(
    STORE_KEYS,
    "readonly",
    (s) => s.get("identity_keypair"),
    "real"
  );
  return row?.value ?? null;
}

export async function saveIdentityKeyPair(keyPair: CryptoKeyPair): Promise<void> {
  await withStore(STORE_KEYS, "readwrite", (s) => s.put({ key: "identity_keypair", value: keyPair }), "real");
}

export async function getAllPasses(space: DataSpace = "real"): Promise<WalletPass[]> {
  const items = await withStore<WalletPass[]>(STORE_PASSES, "readonly", (s) => s.getAll(), space);
  return items.sort((a, b) => b.created_at.localeCompare(a.created_at));
}

export async function putPass(pass: WalletPass, space: DataSpace = "real"): Promise<void> {
  await withStore(STORE_PASSES, "readwrite", (s) => s.put({ ...pass, data_space: space }), space);
}

export async function deletePass(id: string, space: DataSpace = "real"): Promise<void> {
  await withStore(STORE_PASSES, "readwrite", (s) => s.delete(id), space);
}

export async function getAllRequests(space: DataSpace = "real"): Promise<PendingRequest[]> {
  const items = await withStore<PendingRequest[]>(STORE_REQUESTS, "readonly", (s) => s.getAll(), space);
  return items.sort((a, b) => b.created_at.localeCompare(a.created_at));
}

export async function putRequest(request: PendingRequest, space: DataSpace = "real"): Promise<void> {
  await withStore(STORE_REQUESTS, "readwrite", (s) => s.put({ ...request, data_space: space }), space);
}

export async function clearRequests(space: DataSpace = "real"): Promise<void> {
  await withStore(STORE_REQUESTS, "readwrite", (s) => s.clear(), space);
}

export async function getAllReceipts(space: DataSpace = "real"): Promise<ReceiptEntry[]> {
  const items = await withStore<ReceiptEntry[]>(STORE_RECEIPTS, "readonly", (s) => s.getAll(), space);
  return items.sort((a, b) => a.index - b.index);
}

export async function putReceipt(receipt: ReceiptEntry, space: DataSpace = "real"): Promise<void> {
  await withStore(STORE_RECEIPTS, "readwrite", (s) => s.put({ ...receipt, data_space: space }), space);
}

export async function replaceImportedData(
  passes: WalletPass[],
  receipts: ReceiptEntry[],
  space: DataSpace = "real"
): Promise<void> {
  const db = await openDb(space);
  return new Promise((resolve, reject) => {
    const tx = db.transaction([STORE_PASSES, STORE_RECEIPTS], "readwrite");
    const passStore = tx.objectStore(STORE_PASSES);
    const receiptStore = tx.objectStore(STORE_RECEIPTS);
    passStore.clear();
    receiptStore.clear();
    for (const p of passes) passStore.put({ ...p, data_space: space });
    for (const r of receipts) receiptStore.put({ ...r, data_space: space });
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

export async function resetSpaceData(space: DataSpace): Promise<void> {
  const db = await openDb(space);
  return new Promise((resolve, reject) => {
    const stores =
      space === "practice"
        ? [STORE_META, STORE_PASSES, STORE_REQUESTS, STORE_RECEIPTS]
        : [STORE_PASSES, STORE_REQUESTS, STORE_RECEIPTS];
    const tx = db.transaction(stores, "readwrite");
    for (const s of stores) tx.objectStore(s).clear();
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

export async function resetAllWalletData(): Promise<void> {
  for (const space of ["real", "practice"] as DataSpace[]) {
    const db = await openDb(space);
    await new Promise<void>((resolve, reject) => {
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
}
