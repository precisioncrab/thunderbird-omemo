/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Tests for src/omemo/persist.js: batched, non-overlapping saves, and the
 * Thunderbird file access against a fake IOUtils/PathUtils.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { createSaver, storeFileName, legacyStoreFileName, geckoFileAccess } from "../src/omemo/persist.js";
import { createStore, OmemoStore } from "../src/omemo/store.js";

/** Timers the test fires by hand. */
function manualTimers() {
  const pending = new Map();
  let next = 1;
  return {
    setTimer: (fn) => {
      pending.set(next, fn);
      return next++;
    },
    clearTimer: (id) => pending.delete(id),
    fire() {
      const fns = [...pending.values()];
      pending.clear();
      for (const fn of fns) {
        fn();
      }
    },
    get count() {
      return pending.size;
    },
  };
}

/** A promise with its resolve function. */
function deferred() {
  let resolve;
  const promise = new Promise((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

const settle = () => new Promise((r) => setImmediate(r));

test("a burst of changes becomes one write of the latest state", async () => {
  const timers = manualTimers();
  const writes = [];
  let state = 0;
  const saver = createSaver({ write: async (t) => writes.push(t) }, () => `state ${state}`, timers);
  for (state = 1; state <= 5; state++) {
    saver.schedule();
  }
  state = 5;
  assert.equal(timers.count, 1, "one timer for the burst");
  assert.deepEqual(writes, []);
  timers.fire();
  await settle();
  assert.deepEqual(writes, ["state 5"]);
  timers.fire();
  await settle();
  assert.equal(writes.length, 1, "nothing more to write");
});

test("flush writes at once and cancels the timer; with nothing pending it does nothing", async () => {
  const timers = manualTimers();
  const writes = [];
  const saver = createSaver({ write: async (t) => writes.push(t) }, () => "x", timers);
  await saver.flush();
  assert.deepEqual(writes, []);
  saver.schedule();
  await saver.flush();
  assert.deepEqual(writes, ["x"]);
  assert.equal(timers.count, 0);
});

test("writes never overlap, and a change during a write is written after it", async () => {
  const timers = manualTimers();
  const gates = [];
  let active = 0;
  let maxActive = 0;
  const writes = [];
  let state = "a";
  const saver = createSaver({
    write: async (t) => {
      active++;
      maxActive = Math.max(maxActive, active);
      const gate = deferred();
      gates.push(gate);
      await gate.promise;
      writes.push(t);
      active--;
    },
  }, () => state, timers);

  saver.schedule();
  timers.fire(); // first write starts, blocked on its gate
  await settle();
  state = "b";
  saver.schedule();
  const flushed = saver.flush(); // must wait for the first write, then write "b"
  let flushDone = false;
  flushed.then(() => {
    flushDone = true;
  });
  await settle();
  assert.equal(flushDone, false);
  gates[0].resolve();
  await settle();
  assert.equal(gates.length, 2, "the second write started after the first finished");
  assert.equal(flushDone, false, "flush waits for the write it asked for");
  gates[1].resolve();
  await flushed;
  assert.deepEqual(writes, ["a", "b"]);
  assert.equal(maxActive, 1);
});

test("a failed write is reported and retried on the next flush", async () => {
  const timers = manualTimers();
  const errors = [];
  let fail = true;
  const writes = [];
  const saver = createSaver({
    write: async (t) => {
      if (fail) {
        throw new Error("disk full");
      }
      writes.push(t);
    },
  }, () => "data", { ...timers, onError: (e) => errors.push(e.message) });
  saver.schedule();
  await saver.flush();
  assert.deepEqual(errors, ["disk full"]);
  assert.deepEqual(writes, []);
  fail = false;
  await saver.flush();
  assert.deepEqual(writes, ["data"]);
});

test("a failed write is tried again after a while, without waiting for another change", async () => {
  const timers = manualTimers();
  const log = [];
  let fail = true;
  const saver = createSaver({
    write: async (t) => {
      if (fail) {
        throw new Error("disk full");
      }
      log.push(t);
    },
  }, () => "data", { ...timers, onError: (e) => log.push(e.message), onSaved: () => log.push("saved") });
  saver.schedule();
  assert.equal(await saver.flush(), false, "flush tells that it isn't saved");
  assert.equal(timers.count, 1, "the next try");
  timers.fire();
  await settle();
  fail = false;
  assert.equal(timers.count, 1);
  timers.fire();
  await settle();
  assert.deepEqual(log, ["disk full", "disk full", "data", "saved"]);
  assert.equal(timers.count, 0);
  assert.equal(await saver.flush(), true);
});

test("a closed saver writes what's pending, and nothing after that", async () => {
  const timers = manualTimers();
  const writes = [];
  let state = "a";
  const saver = createSaver({ write: async (t) => writes.push(t) }, () => state, timers);
  saver.schedule();
  await saver.close();
  assert.deepEqual(writes, ["a"]);
  state = "b";
  saver.schedule();
  timers.fire();
  await saver.flush();
  assert.deepEqual(writes, ["a"], "the account may have loaded the file again since");
});

test("store file names: the bare JID, lowercased, with odd characters percent-encoded", () => {
  assert.equal(storeFileName("Alice@Example.org/Thunderbird"), "alice@example.org.json");
  assert.equal(storeFileName("we ird\\na:me@host"), "we%20ird%5Cna%3Ame@host.json");
  assert.equal(storeFileName("jürgen@example.org"), "j%C3%BCrgen@example.org.json");
  assert.throws(() => storeFileName("/resource"), /needs the account's JID/);
  assert.equal(legacyStoreFileName("we ird\\na:me@host"), "we_ird_na_me@host.json", "0.1.0's names");
});

test("store file names never collide: +, _, escapes and non-ASCII JIDs each get their own", () => {
  const jids = [
    "alice+work@example.org",
    "alice_work@example.org",
    "alice%2Bwork@example.org",
    "alice%2bwork@example.org",
    "alice\\20work@example.org",
    "alice work@example.org",
    "alicé@example.org",
    "aliceé@example.org",
    "alice_@example.org",
    "alice\u{1F600}@example.org",
    "alice?@example.org",
  ];
  // Case-insensitively too, as on Windows and macOS.
  const names = jids.map((j) => storeFileName(j).toLowerCase());
  assert.equal(new Set(names).size, new Set(jids.map((j) => j.toLowerCase())).size);
  assert.equal(legacyStoreFileName(jids[0]), legacyStoreFileName(jids[1]), "the old names did collide");
});

/** An in-memory IOUtils/PathUtils, recording calls. */
function fakeGecko({ failPermissions = false } = {}) {
  const files = new Map();
  const dirs = new Set();
  const calls = [];
  return {
    files,
    dirs,
    calls,
    PathUtils: { profileDir: "/profile", join: (...parts) => parts.join("/") },
    IOUtils: {
      exists: async (p) => files.has(p) || dirs.has(p),
      readUTF8: async (p) => files.get(p),
      makeDirectory: async (p, opts) => {
        calls.push(["makeDirectory", p, opts]);
        dirs.add(p);
      },
      writeUTF8: async (p, text, opts) => {
        calls.push(["writeUTF8", p, opts]);
        files.set(p, text);
      },
      setPermissions: async (p, mode) => {
        calls.push(["setPermissions", p, mode]);
        if (failPermissions) {
          throw new Error("not supported");
        }
      },
      move: async (from, to, opts) => {
        calls.push(["move", from, to, opts]);
        if (opts?.noOverwrite && files.has(to)) {
          throw new Error("exists");
        }
        files.set(to, files.get(from));
        files.delete(from);
      },
    },
  };
}

test("Thunderbird file access: <profile>/omemo/<jid>.json, atomic writes, owner-only permissions", async () => {
  const gecko = fakeGecko();
  const access = geckoFileAccess("bob@example.org/x", gecko);
  assert.equal(access.path, "/profile/omemo/bob@example.org.json");
  assert.equal(await access.read(), null, "no file yet");
  await access.write("{}");
  assert.equal(await access.read(), "{}");
  assert.deepEqual(gecko.calls, [
    ["makeDirectory", "/profile/omemo", { ignoreExisting: true }],
    ["writeUTF8", "/profile/omemo/bob@example.org.json", { tmpPath: "/profile/omemo/bob@example.org.json.tmp" }],
    ["setPermissions", "/profile/omemo/bob@example.org.json", 0o600],
  ]);
  const windows = fakeGecko({ failPermissions: true });
  await geckoFileAccess("bob@example.org", windows).write("{}");
  assert.equal(windows.files.size, 1, "a permissions failure (Windows) doesn't fail the write");
});

test("end to end: a store saves through the saver and loads back", async () => {
  const gecko = fakeGecko();
  const access = geckoFileAccess("carol@example.org", gecko);
  const timers = manualTimers();
  let store = null;
  const saver = createSaver(access, () => JSON.stringify(store.toJSON()), timers);
  store = createStore({ onChange: () => saver.schedule() });
  store.removePreKey("twomemo", 1);
  await saver.flush();
  const loaded = OmemoStore.fromJSON(JSON.parse(await access.read()));
  assert.equal(loaded.deviceId, store.deviceId);
  assert.equal(loaded.preKey("twomemo", 1), null);
});

/** A saved store whose own device list (under `owners`) has its device id. */
function savedStoreOf(...owners) {
  const store = createStore();
  for (const jid of owners) {
    store.setDevices("twomemo", jid, [{ id: store.deviceId }]);
  }
  return JSON.stringify(store.toJSON());
}

test("a store under its 0.1.0 name moves to the new name when it's this account's", async () => {
  const gecko = fakeGecko();
  const text = savedStoreOf("alice+work@example.org");
  gecko.files.set("/profile/omemo/alice_work@example.org.json", text);
  const access = geckoFileAccess("alice+work@example.org", gecko);
  assert.equal(access.path, "/profile/omemo/alice%2Bwork@example.org.json");
  assert.equal(await access.read(), text);
  assert.deepEqual([...gecko.files.keys()], ["/profile/omemo/alice%2Bwork@example.org.json"], "moved, not copied");
  assert.equal(await access.read(), text, "and read from the new name after");
});

test("a 0.1.0 store another account owns is left for it; this account starts fresh", async () => {
  const gecko = fakeGecko();
  const legacy = "/profile/omemo/alice_work@example.org.json";
  // alice_work's own store: alice+work must not take it.
  gecko.files.set(legacy, savedStoreOf("alice_work@example.org"));
  assert.equal(await geckoFileAccess("alice+work@example.org", gecko).read(), null);
  // A store both accounts wrote to (the old collision): alice_work, whose
  // name didn't change, keeps it.
  gecko.files.set(legacy, savedStoreOf("alice+work@example.org", "alice_work@example.org"));
  assert.equal(await geckoFileAccess("alice+work@example.org", gecko).read(), null);
  assert.ok(gecko.files.has(legacy));
  assert.equal(await geckoFileAccess("alice_work@example.org", gecko).read(), gecko.files.get(legacy));
  assert.equal(gecko.calls.some((c) => c[0] === "move"), false);
});
