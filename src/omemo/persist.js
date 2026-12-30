/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Saving the key store (docs/TASKS.md 3.2). One JSON file per account under
 * <profile>/omemo/. Changes are batched: the store's onChange schedules a
 * write a moment later, so a burst of changes (a message to five devices)
 * costs one write, and writes never overlap. Each write goes to a temporary
 * file first and replaces the old one only when complete.
 *
 * The file access is passed in, so this runs under Node in tests;
 * geckoFileAccess() is the Thunderbird version, built on IOUtils and
 * PathUtils (available in Thunderbird's privileged module scope).
 */

/**
 * @typedef {object} FileAccess
 * @property {() => Promise<string|null>} read - the saved text, or null if
 *   there's no file yet.
 * @property {(text: string) => Promise<void>} write - replaces the file
 *   atomically.
 */

/**
 * Batches saves of `getText()` through `access.write`.
 *
 * @param {FileAccess} access
 * @param {() => string} getText - called at write time, so the latest
 *   state is what gets written.
 * @param {object} [options]
 * @param {number} [options.delayMs] - how long to wait for more changes.
 * @param {number} [options.retryMs] - after a failed write, how long until
 *   the next try (a change or a flush tries sooner).
 * @param {(e: Error) => void} [options.onError] - a failed write.
 * @param {() => void} [options.onSaved] - the first good write after a
 *   failed one.
 * @param {typeof setTimeout} [options.setTimer]
 * @param {typeof clearTimeout} [options.clearTimer]
 * @returns {{ schedule: () => void, flush: () => Promise<boolean>, close: () => Promise<boolean> }}
 */
export function createSaver(access, getText, { delayMs = 500, retryMs = 60000, onError = () => {}, onSaved = () => {}, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  let timer = null;
  let dirty = false;
  let writing = null; // the in-flight write, if any
  let failing = false; // the last write failed
  let closed = false;

  function writeAfter(ms) {
    timer = setTimer(() => {
      writeNow();
    }, ms);
  }

  async function writeNow() {
    timer = null;
    // Wait out any write in flight, including one another caller starts
    // while we wait, so we return only once our change is on disk.
    while (writing) {
      await writing;
    }
    if (!dirty) {
      return true;
    }
    dirty = false;
    let error = null;
    const current = (async () => {
      try {
        await access.write(getText());
      } catch (e) {
        error = e ?? new Error("unknown error");
        dirty = true; // keep it for the next attempt
      }
    })();
    writing = current;
    await current;
    if (writing === current) {
      writing = null;
    }
    if (error) {
      failing = true;
      onError(error);
      if (timer === null && !closed) {
        writeAfter(retryMs);
        timer?.unref?.(); // Node (tests): don't keep the process alive
      }
    } else if (failing) {
      failing = false;
      onSaved();
    }
    return !error;
  }

  async function flush() {
    if (timer !== null) {
      clearTimer(timer);
      timer = null;
    }
    return writeNow();
  }

  return {
    /** Marks the store changed and writes it after delayMs. */
    schedule() {
      if (closed) {
        return;
      }
      dirty = true;
      if (timer === null) {
        writeAfter(delayMs);
      }
    },
    /**
     * Writes any pending change now (e.g. at shutdown).
     *
     * @returns {Promise<boolean>} whether everything is saved.
     */
    flush,
    /**
     * Writes any pending change, and nothing after that: once the account
     * disconnects, its file may be loaded again by the next connection, and
     * this copy is out of date.
     */
    async close() {
      closed = true;
      const saved = await flush();
      dirty = false;
      return saved;
    },
  };
}

function bareOf(jid) {
  const slash = jid.indexOf("/");
  const bare = (slash < 0 ? jid : jid.slice(0, slash)).toLowerCase();
  if (!bare) {
    throw new Error("A store needs the account's JID.");
  }
  return bare;
}

/**
 * The file name for an account's store: its bare JID, lowercased, with
 * every character other than a-z 0-9 @ . _ - percent-encoded (as UTF-8).
 * Different JIDs always get different names, even on a file system that
 * ignores case: the hex is always uppercase and a literal % is encoded too.
 *
 * @param {string} jid
 * @returns {string}
 */
export function storeFileName(jid) {
  let name = "";
  for (const ch of bareOf(jid)) {
    name += /[a-z0-9@._-]/.test(ch)
      ? ch
      : [...new TextEncoder().encode(ch)].map((b) => `%${b.toString(16).toUpperCase().padStart(2, "0")}`).join("");
  }
  return `${name}.json`;
}

/**
 * The file name 0.1.0 and earlier used, which replaced unusual characters
 * with "_", so different JIDs could share one (alice+work and alice_work).
 *
 * @param {string} jid
 * @returns {string}
 */
export function legacyStoreFileName(jid) {
  return `${bareOf(jid).replace(/[^a-z0-9@._-]/g, "_")}.json`;
}

/** The JIDs whose own device list, in a saved store, has the store's device id. */
function ownersOf(data) {
  const entries = Array.isArray(data?.devices) ? data.devices : [];
  return new Set(entries
    .filter((e) => typeof e?.jid === "string" && e.jid && Array.isArray(e.devices) && e.devices.some((d) => d?.id === data.deviceId))
    .map((e) => e.jid));
}

/**
 * Thunderbird file access for one account's store, in <profile>/omemo/.
 * The file holds private keys, so on systems with Unix permissions it is
 * made readable by the user only.
 *
 * A store saved under its legacy name (legacyStoreFileName) is moved to the
 * new name on first read, if it's this account's: our own device list in it
 * has its device id, and no JID whose name didn't change (the other account
 * of a colliding pair) claims it too. Otherwise it's left where it is, and
 * this account starts with new keys.
 *
 * @param {string} jid - the account's JID.
 * @param {object} [globals] - IOUtils and PathUtils; defaults to the
 *   module scope's (tests pass fakes).
 * @returns {FileAccess & { path: string }}
 */
export function geckoFileAccess(jid, { IOUtils = globalThis.IOUtils, PathUtils = globalThis.PathUtils } = {}) {
  const dir = PathUtils.join(PathUtils.profileDir, "omemo");
  const path = PathUtils.join(dir, storeFileName(jid));
  const legacyName = legacyStoreFileName(jid);
  const legacyPath = PathUtils.join(dir, legacyName);
  return {
    path,
    async read() {
      if (await IOUtils.exists(path)) {
        return IOUtils.readUTF8(path);
      }
      if (legacyPath === path || !(await IOUtils.exists(legacyPath))) {
        return null;
      }
      const text = await IOUtils.readUTF8(legacyPath);
      let owners;
      try {
        owners = ownersOf(JSON.parse(text));
      } catch (e) {
        throw new Error(`The key store ${legacyName} couldn't be read: ${e?.message ?? e}`);
      }
      const bare = bareOf(jid);
      if (!owners.has(bare) || [...owners].some((j) => j !== bare && storeFileName(j) === legacyName)) {
        return null;
      }
      await IOUtils.move(legacyPath, path, { noOverwrite: true });
      return text;
    },
    async write(text) {
      await IOUtils.makeDirectory(dir, { ignoreExisting: true });
      await IOUtils.writeUTF8(path, text, { tmpPath: `${path}.tmp` });
      try {
        await IOUtils.setPermissions(path, 0o600);
      } catch {
        // Windows has no Unix permissions; the profile folder is per-user.
      }
    },
  };
}
