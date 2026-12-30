/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * When a message may go out unencrypted: with "use OMEMO when available",
 * only to contacts who never used OMEMO with us (or after /omemo off), and
 * never because the add-on couldn't decide.
 */

import test from "node:test";
import assert from "node:assert/strict";
import * as f from "../src/omemo/formats.js";
import { parseXml, serialize } from "../src/omemo/xml.js";
import { createStore, OmemoStore } from "../src/omemo/store.js";
import { parseToXmlNode } from "./fake-thunderbird.js";
import { T1, CAROL, STATES, setup, until, bodies, errors, plainSends, lastSaid, encryptedXml, chatStanza, withFallback } from "./two-accounts.js";

const LIST_NODES = ["oldmemo", "twomemo"].map((ns) => f.deviceListLocation(ns).node);
const HELD = /not sent.*carol@example\.org used OMEMO before, but their server lists no OMEMO devices for them now\. .*\/omemo off/;

/** test1 and carol, with one encrypted message sent and read. */
async function encryptedChat() {
  const ctx = await setup({ jids: [T1, CAROL] });
  const conv = ctx.tb.makeConversation(ctx.accounts[T1], CAROL);
  conv.dispatchMessage("first");
  await until(() => ctx.accounts[CAROL].received.length === 1, "carol's copy");
  return { ...ctx, conv };
}

/** Pushes from carol for both device list nodes, each with an empty list. */
async function pushEmptyLists({ accounts, storeOf }) {
  for (const ns of ["oldmemo", "twomemo"]) {
    accounts[T1].onMessageStanza(parseToXmlNode(`<message xmlns="jabber:client" from="${CAROL}" to="${T1}" type="headline">` +
      `<event xmlns="http://jabber.org/protocol/pubsub#event"><items node="${f.deviceListLocation(ns).node}"><item id="current">` +
      `${serialize(f.buildDeviceList(ns, []))}</item></items></event></message>`));
  }
  await until(() => !storeOf(T1).devices("twomemo", CAROL).length && !storeOf(T1).devices("oldmemo", CAROL).length, "the pushes");
}

/** Makes the server answer requests for carol's device lists with this error. */
function failLists(server, type, condition) {
  const connect = server.connect;
  server.connect = (from) => {
    const send = connect(from);
    return (iq) => {
      const text = serialize(iq);
      return text.includes(`to="${CAROL}"`) && LIST_NODES.some((n) => text.includes(`node="${n}"`))
        ? Promise.resolve(parseXml(`<iq xmlns="jabber:client" type="error"><error type="${type}"><${condition} xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`))
        : send(iq);
    };
  };
  return () => {
    server.connect = connect;
  };
}

test("mode 'available': a contact who used OMEMO before and lists no devices now: the message waits for the user's choice", async () => {
  const { tb, server, bridge, conv, ...ctx } = await encryptedChat();
  for (const node of LIST_NODES) {
    server.accounts.get(CAROL).delete(node);
  }
  await pushEmptyLists(ctx);

  conv.dispatchMessage("second");
  await until(() => errors(conv).length + plainSends(tb).length === 1, "the answer");
  assert.deepEqual(plainSends(tb), []);
  assert.match(errors(conv)[0], HELD);
  assert.equal(conv.encryptionState, STATES.ENABLED, "the lock doesn't say unencrypted");
  bridge.runCommand(conv, "status");
  await until(() => /Setting:/.test(lastSaid(conv)), "the status");
  assert.match(lastSaid(conv), /Messages to carol@example\.org are held back: they used OMEMO before/);

  // The user's own choice still sends it.
  bridge.runCommand(conv, "off");
  conv.dispatchMessage("third");
  await until(() => plainSends(tb).length === 1, "the unencrypted send");
  assert.deepEqual(plainSends(tb), ["third"]);
});

test("mode 'available': a push with nothing on it, while the server still lists the contact's devices, doesn't stop encryption", async () => {
  const { tb, accounts, conv, ...ctx } = await encryptedChat();
  await pushEmptyLists({ accounts, ...ctx });
  conv.dispatchMessage("second");
  await until(() => accounts[CAROL].received.length + plainSends(tb).length === 2, "the second message");
  assert.deepEqual(plainSends(tb), []);
  assert.deepEqual(bodies(accounts[CAROL]), ["first", "second"]);
});

for (const condition of ["remote-server-not-found", "undefined-condition"]) {
  test(`mode 'available': device lists that can't be read after a reconnect (${condition}) hold every message back, not only the first`, async () => {
    const { tb, server, accounts, conv, reconnect } = await encryptedChat();
    const stop = failLists(server, "cancel", condition);
    await reconnect(T1);
    conv.dispatchMessage("second");
    await until(() => errors(conv).length + plainSends(tb).length === 1, "the second message's answer");
    conv.dispatchMessage("third");
    await until(() => errors(conv).length + plainSends(tb).length === 2, "the third message's answer");
    assert.deepEqual(plainSends(tb), []);
    assert.equal(errors(conv).length, 2);

    // The server answers again: the next try goes out encrypted at once.
    stop();
    conv.dispatchMessage("fourth");
    await until(() => accounts[CAROL].received.length === 2 || errors(conv).length === 3, "the fourth message");
    assert.deepEqual(bodies(accounts[CAROL]), ["first", "fourth"]);
  });
}

test("a contact counts as having used OMEMO once we have a session with them or a key of theirs", async () => {
  const store = createStore();
  assert.equal(store.hasUsedOmemo(CAROL), false);
  store.setDevices("oldmemo", CAROL, []);
  store.setEncryptionChoice(CAROL, null);
  assert.equal(store.hasUsedOmemo(CAROL), false, "a list alone doesn't count");
  store.setDeviceKey(CAROL, 7, "11111111 22222222 33333333 44444444 55555555 66666666 77777777 88888888");
  assert.equal(store.hasUsedOmemo("Carol@Example.org/phone"), true);
  assert.equal(store.hasUsedOmemo("arol@example.org"), false);
  assert.equal(OmemoStore.fromJSON(store.toJSON()).hasUsedOmemo(CAROL), true);

  const other = createStore();
  const peer = createStore();
  encryptedXml("oldmemo", other, { jid: T1, body: "hi" }, { jid: CAROL, store: peer });
  assert.equal(other.hasUsedOmemo(CAROL), true, "a session counts");
  assert.equal(other.hasUsedOmemo(T1), false);
});

test("a message isn't sent when the add-on can't tell whether the chat is encrypted", async () => {
  const { tb, storeOf, accounts } = await setup({ jids: [T1], mode: "manual" });
  const conv = tb.makeConversation(accounts[T1], CAROL);
  storeOf(T1).encryptionChoice = () => {
    throw new Error("boom");
  };
  conv.dispatchMessage("hello");
  assert.deepEqual(plainSends(tb), []);
  assert.equal(errors(conv).length, 1);
  assert.match(errors(conv)[0], /Your message was not sent, because the add-on couldn't tell whether this chat is encrypted: boom/);
});

test("a failing diagnostic doesn't change how a message is sent", async () => {
  const { tb, bridge, accounts } = await setup({
    jids: [T1, CAROL],
    mode: "manual",
    onOutgoing: () => {
      throw new Error("no listener");
    },
  });
  const conv = tb.makeConversation(accounts[T1], CAROL);
  conv.dispatchMessage("plain chat");
  assert.deepEqual(plainSends(tb), ["plain chat"]);
  bridge.runCommand(conv, "on");
  conv.dispatchMessage("encrypted chat");
  await until(() => accounts[CAROL].received.length + plainSends(tb).length === 2, "the second message");
  assert.deepEqual(bodies(accounts[CAROL]), ["encrypted chat"]);
  assert.deepEqual(plainSends(tb), ["plain chat"]);
});

test("reading a contact's encrypted message is enough for replies to stay encrypted or wait", async () => {
  const { tb, storeOf, accounts } = await setup({ jids: [T1] });
  const phone = createStore();
  const conv = tb.makeConversation(accounts[T1], CAROL);
  const encrypted = encryptedXml("oldmemo", phone, { jid: CAROL, body: "hi" }, { jid: T1, store: storeOf(T1) });
  accounts[T1].onMessageStanza(chatStanza(`${CAROL}/phone`, T1, withFallback(encrypted)));
  assert.deepEqual(bodies(accounts[T1]), ["hi"]);
  conv.dispatchMessage("reply");
  await until(() => errors(conv).length + plainSends(tb).length === 1, "the answer");
  assert.deepEqual(plainSends(tb), []);
  assert.match(errors(conv)[0], HELD);
});
