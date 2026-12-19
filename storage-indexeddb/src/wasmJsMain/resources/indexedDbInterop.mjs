export function jsOpenDb(name) {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open(name, 1);
        request.onupgradeneeded = () => request.result.createObjectStore("kv");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}

export function jsLoadAll(db) {
    return new Promise((resolve, reject) => {
        const promise = new Promise((resolveTransaction, rejectTransaction) => {
            const tx = db.transaction("kv", "readonly");
            const store = tx.objectStore("kv");
            const keys = store.getAllKeys();
            const values = store.getAll();
            tx.oncomplete = () => resolveTransaction({ keys: keys.result, values: values.result });
            tx.onerror = () => rejectTransaction(tx.error);
            tx.onabort = () => rejectTransaction(tx.error || new Error("aborted"));
        });
        db.__starkenPending = db.__starkenPending || [];
        db.__starkenPending.push(promise);
        promise.then(
            () => db.__starkenPending.splice(db.__starkenPending.indexOf(promise), 1),
            () => db.__starkenPending.splice(db.__starkenPending.indexOf(promise), 1),
        );
        promise.then(resolve, reject);
    });
}

export function jsResultKeys(result) {
    return result.keys;
}

export function jsResultValues(result) {
    return result.values;
}

export function jsLength(array) {
    return array.length;
}

export function jsKeyAt(array, index) {
    return array[index];
}

export function jsValueAt(array, index) {
    return array[index];
}

export function jsNewOps() {
    return [];
}

export function jsPutOp(ops, key, value) {
    ops.push([key, value]);
}

export function jsDeleteOp(ops, key) {
    ops.push([key, null]);
}

export function jsCommit(db, ops) {
    return new Promise((resolve, reject) => {
        const promise = new Promise((resolveTransaction, rejectTransaction) => {
            let tx;
            try {
                tx = db.transaction("kv", "readwrite", { durability: "strict" });
            } catch {
                tx = db.transaction("kv", "readwrite");
            }
            const store = tx.objectStore("kv");
            for (let i = 0; i < ops.length; i++) {
                const [key, value] = ops[i];
                if (value === null) {
                    store.delete(key);
                } else {
                    store.put(value, key);
                }
            }
            tx.oncomplete = () => resolveTransaction(null);
            tx.onerror = () => rejectTransaction(tx.error);
            tx.onabort = () => rejectTransaction(tx.error || new Error("aborted"));
        });
        db.__starkenPending = db.__starkenPending || [];
        db.__starkenPending.push(promise);
        promise.then(
            () => db.__starkenPending.splice(db.__starkenPending.indexOf(promise), 1),
            () => db.__starkenPending.splice(db.__starkenPending.indexOf(promise), 1),
        );
        promise.then(resolve, reject);
    });
}

export function jsCloseDb(db) {
    return new Promise((resolve, reject) => {
        const pending = (db.__starkenPending || []).slice();
        db.close();
        Promise.all(pending.map((promise) => promise.then(() => {}, () => {}))).then(resolve, reject);
    });
}

export function jsAcquireLock(name) {
    return new Promise((resolve, reject) => {
        if (typeof navigator === "undefined" || !navigator.locks) {
            resolve("unsupported");
            return;
        }
        let requestPromise;
        requestPromise = navigator.locks.request(
            "starken-e2ee:" + name,
            { ifAvailable: true },
            (lock) => {
                if (!lock) {
                    resolve("busy");
                    return null;
                }
                resolve("acquired");
                return new Promise((release) => {
                    globalThis.__starkenLockReleasers = globalThis.__starkenLockReleasers || {};
                    globalThis.__starkenLockReleasers[name] = () => {
                        release();
                        return requestPromise;
                    };
                });
            },
        );
        requestPromise.catch(reject);
    });
}

export function jsReleaseLock(name) {
    return new Promise((resolve, reject) => {
        const releasers = globalThis.__starkenLockReleasers;
        if (!releasers || !releasers[name]) {
            resolve(null);
            return;
        }
        const done = releasers[name]();
        delete releasers[name];
        Promise.resolve(done).then(() => resolve(null), reject);
    });
}

export function jsString(value) {
    return String(value);
}

export function newUint8Array(length) {
    return new Uint8Array(length);
}

export function uint8ArrayValue(array, index) {
    return array[index];
}

export function setUint8ArrayValue(array, index, value) {
    array[index] = value;
}

// Little-endian 32-bit access: one Wasm/JS boundary crossing per four bytes.
export function uint8ArrayWord(array, offset) {
    return array[offset] | (array[offset + 1] << 8) | (array[offset + 2] << 16) | (array[offset + 3] << 24);
}

export function setUint8ArrayWord(array, offset, word) {
    array[offset] = word;
    array[offset + 1] = word >> 8;
    array[offset + 2] = word >> 16;
    array[offset + 3] = word >> 24;
}

export function browserApisAvailable() {
    return typeof indexedDB !== "undefined" && typeof navigator !== "undefined" && !!navigator.locks;
}

export function uniqueDatabaseName() {
    return "starken-e2ee-test-" + Date.now() + "-" + Math.random();
}
