/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Messages that arrive right after connecting, before the account's keys are
 * loaded: they wait, and are then shown decrypted and in order.
 */

import test from "node:test";
import assert from "node:assert/strict";
import * as f from "../src/omemo/formats.js";
import { createStore } from "../src/omemo/store.js";
import { T1, CAROL, setup, until, tick, bodies, errors, encryptedXml, chatStanza, withFallback, publishPhone, readBy, messagesOf } from "./two-accounts.js";
import { FALLBACK_BODY } from "../src/omemo/bridge.js";
import { parseToXmlNode } from "./fake-thunderbird.js";

/** Something to wait for: `open()` lets everyone through. */
function gate() {
  let open;
  const passed = new Promise((r) => {
    open = r;
  });
  return { passed, open };
}

/** test1, which has read a message from carol's phone, disconnected again. `prepare` runs before that. */
async function offline(prepare = () => {}) {
  const ctx = await setup({ jids: [T1] });
  const { accounts, storeOf, server } = ctx;
  const phone = createStore();
  publishPhone(server, CAROL, phone);
  const t1 = { jid: T1, store: storeOf(T1) };
  const account = accounts[T1];
  const encrypted = (body) => chatStanza(`${CAROL}/phone`, T1, withFallback(encryptedXml("oldmemo", phone, { jid: CAROL, body }, t1)));
  const plain = (body, type = "chat", from = CAROL) =>
    parseToXmlNode(`<message xmlns="jabber:client" from="${from}/phone" to="${T1}" type="${type}"><body>${body}</body></message>`);
  account.onMessageStanza(encrypted("before"));
  assert.deepEqual(bodies(account), ["before"]);
  prepare(ctx);
  account._disconnect();
  await tick(20);
  account.received.length = 0;
  return { ...ctx, account, phone, encrypted, plain };
}

/** Makes reading test1's key file wait for a gate, and optionally fail. */
function slowRead(files, error = null) {
  const file = files.get(T1);
  const g = gate();
  files.set(T1, {
    ...file,
    read: async () => {
      await g.passed;
      if (error) {
        throw error;
      }
      return file.read();
    },
  });
  return g;
}

test("messages that arrive before the keys are loaded are shown decrypted once they are, in order", async () => {
  const { account, files, encrypted, plain, lines } = await offline();
  const g = slowRead(files);
  account.onConnection();
  account.onMessageStanza(plain("first, unencrypted"));
  account.onMessageStanza(encrypted("second"));
  account.onMessageStanza(plain("third, unencrypted", "chat", "dave@example.org"));
  account.onMessageStanza(encrypted("fourth"));
  account.onMessageStanza(plain("room talk", "groupchat", "room@muc.example.org"));
  await tick(100);
  assert.deepEqual(bodies(account), ["first, unencrypted", "room talk"], "nothing encrypted is shown as it is");
  g.open();
  await until(() => bodies(account).length === 5, "the others");
  assert.deepEqual(bodies(account).slice(2), ["second", "third, unencrypted", "fourth"]);
  await until(() => lines.filter((l) => l.startsWith("OMEMO ready")).length === 2, "OMEMO to start again");
  account.onMessageStanza(encrypted("fifth"));
  assert.equal(bodies(account).at(-1), "fifth");
});

test("reading them doesn't wait for the server", async () => {
  const { account, server, encrypted, lines } = await offline();
  const connect = server.connect;
  const g = gate();
  server.connect = (jid) => async (iq) => {
    await g.passed;
    return connect(jid)(iq);
  };
  account.onConnection();
  account.onMessageStanza(encrypted("no answer from the server yet"));
  await until(() => bodies(account).length === 1, "the message");
  assert.deepEqual(bodies(account), ["no answer from the server yet"]);
  g.open();
  await until(() => lines.filter((l) => l.startsWith("OMEMO ready")).length === 2, "OMEMO to start again");
});

test("a message sent before OMEMO has started still waits for the current device lists", async () => {
  // An old install of ours that goes off our own list while we're offline.
  const gone = createStore();
  const { account, tb, phone } = await offline(({ server, storeOf }) => {
    const store = storeOf(T1);
    store.setDevices("oldmemo", T1, [{ id: store.deviceId }, { id: gone.deviceId }]);
    server.put(T1, f.bundleLocation("oldmemo", gone.deviceId).node, "current", f.buildBundle("oldmemo", gone.bundle("oldmemo")));
  });
  const conv = tb.makeConversation(account, CAROL);
  account.onConnection();
  await tick(10); // the keys may be loaded by now, our lists aren't read yet
  conv.dispatchMessage("hello");
  await until(() => messagesOf(account).some((x) => x.includes("<payload")) || errors(conv).length, "the message");
  assert.deepEqual(errors(conv), []);
  const xml = messagesOf(account).at(-1);
  assert.equal(readBy(phone, CAROL, xml).body, "hello");
  assert.equal(xml.includes(`rid="${gone.deviceId}"`), false);
});

test("an account without keys yet: the message waits until they're made, then says it wasn't for this device", async () => {
  const other = await setup({ jids: [T1] });
  const { tb, accounts } = await setup({ jids: [T1] });
  const phone = createStore();
  const xml = encryptedXml("oldmemo", phone, { jid: CAROL, body: "x" }, { jid: T1, store: other.storeOf(T1) });
  const account = tb.makeAccount("new@example.org");
  account.onConnection();
  account.onMessageStanza(chatStanza(`${CAROL}/phone`, "new@example.org", withFallback(xml)));
  assert.deepEqual(bodies(account), []);
  await until(() => bodies(account).length === 1, "the message");
  assert.match(bodies(account)[0], /^\[OMEMO\] This message wasn't encrypted for this device/);
  assert.deepEqual(bodies(accounts[T1]), []);
});

test("if the keys can't be loaded, waiting messages reach Thunderbird as they came", async () => {
  const { account, files, encrypted, plain } = await offline();
  const g = slowRead(files, new Error("unreadable"));
  account.onConnection();
  account.onMessageStanza(encrypted("x"));
  account.onMessageStanza(plain("y"));
  assert.deepEqual(bodies(account), []);
  g.open();
  await until(() => bodies(account).length === 2, "both messages");
  assert.deepEqual(bodies(account), [FALLBACK_BODY, "y"]);
  account.onMessageStanza(encrypted("z"));
  assert.equal(bodies(account).at(-1), FALLBACK_BODY, "later ones don't wait");
});

test("waiting messages survive a disconnect, and reach Thunderbird if the add-on is removed", async () => {
  const { account, files, encrypted } = await offline();
  const file = files.get(T1);
  slowRead(files);
  account.onConnection();
  account.onMessageStanza(encrypted("kept"));
  account._disconnect();
  files.set(T1, file);
  await tick(20);
  assert.deepEqual(bodies(account), []);
  account.onConnection();
  await until(() => bodies(account).length === 1, "the message");
  assert.deepEqual(bodies(account), ["kept"]);

  const again = await offline();
  slowRead(again.files);
  again.account.onConnection();
  again.account.onMessageStanza(again.encrypted("x"));
  await again.bridge.uninstall();
  assert.deepEqual(bodies(again.account), [FALLBACK_BODY]);
});

test("a quick reconnect loads the keys as the last connection left them", async () => {
  const { account, files, storeOf, bridge, lines } = await offline();
  const ready = () => lines.filter((l) => l.startsWith("OMEMO ready")).length;
  account.onConnection();
  await until(() => ready() === 2, "OMEMO to start again");
  const file = files.get(T1);
  const g = gate();
  files.get(T1).write = async (text) => {
    await g.passed; // a disk that takes its time
    file.saved = text;
  };
  const read = file.read;
  file.read = async () => file.saved ?? read();
  storeOf(T1).setEncryptionChoice(CAROL, "off");
  account._disconnect();
  account.onConnection();
  await tick(120);
  g.open();
  await until(() => bridge.accounts.get(account)?.store, "the keys");
  assert.equal(storeOf(T1).encryptionChoice(CAROL), "off");
  await until(() => ready() === 3, "OMEMO to start once more");
});

test("where the add-on doesn't decrypt, nothing waits", async () => {
  const { accounts, files } = await setup({ jids: [T1], mode: null });
  const other = createStore();
  accounts[T1]._disconnect();
  await tick(20);
  slowRead(files);
  accounts[T1].onConnection();
  const xml = encryptedXml("oldmemo", createStore(), { jid: CAROL, body: "x" }, { jid: T1, store: other });
  accounts[T1].onMessageStanza(chatStanza(`${CAROL}/phone`, T1, withFallback(xml)));
  assert.deepEqual(bodies(accounts[T1]), [FALLBACK_BODY]);
});
