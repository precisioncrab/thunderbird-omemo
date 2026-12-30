/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Trust that lasts: once a contact has had a verified device, their new
 * devices wait for approval whatever happens to that device later; and a
 * notice about a new or changed key is always shown, also when the key
 * first arrived in an empty message.
 */

import test from "node:test";
import assert from "node:assert/strict";
import * as f from "../src/omemo/formats.js";
import { createStore, OmemoStore } from "../src/omemo/store.js";
import { decideTrust } from "../src/omemo/trust.js";
import { T1, T2, CAROL, setup, until, bodies, said, lastSaid, fpOf, reinstalled, encryptedXml, chatStanza, withFallback } from "./two-accounts.js";

const fp = (c) => Array(8).fill(c.repeat(8)).join(" ");
const reload = (store) => OmemoStore.fromJSON(JSON.parse(JSON.stringify(store.toJSON())));
const CHANGED = /security key of carol@example\.org's device \d+ has changed/;

test("after a contact's verified device is distrusted (or only trusted), a new device of theirs still waits for approval", () => {
  for (const later of ["distrusted", "trusted"]) {
    let store = createStore();
    decideTrust(store, CAROL, 1, fp("a"));
    store.setTrust(CAROL, fp("a"), "verified");
    store.setTrust(CAROL, fp("a"), later);
    store = reload(store);
    const d = decideTrust(store, CAROL, 2, fp("b"));
    assert.deepEqual([d.use, d.state, d.notices.map((n) => n.type)], [false, "undecided", ["new-undecided"]], later);
    assert.equal(decideTrust(store, T1, 2, fp("b")).state, "blind", "other contacts are unaffected");
  }
});

test("a key store from before this was remembered gets it from the devices that are verified in it", () => {
  const store = createStore();
  store.setTrust(CAROL, fp("a"), "verified");
  store.setTrust(T2, fp("b"), "trusted");
  const old = store.toJSON();
  delete old.verifiedOnce;
  const loaded = OmemoStore.fromJSON(old);
  assert.equal(loaded.hasVerified(CAROL), true);
  assert.equal(loaded.hasVerified(T2), false);
  loaded.setTrust(CAROL, fp("a"), "distrusted");
  assert.equal(reload(loaded).hasVerified(CAROL), true, "and keeps it from then on");
  assert.throws(() => OmemoStore.fromJSON({ ...store.toJSON(), verifiedOnce: ["Not@Lower"] }), /invalid/);
  assert.throws(() => OmemoStore.fromJSON({ ...store.toJSON(), verifiedOnce: {} }), /invalid/);
});

test("/omemo trust leaves a verified device verified, and says so", async () => {
  const { tb, bridge, accounts, storeOf } = await setup();
  const conv = tb.makeConversation(accounts[T1], T2);
  conv.dispatchMessage("first");
  await until(() => accounts[T2].received.length === 1, "delivery");
  const t2 = storeOf(T2);
  bridge.runCommand(conv, `verify ${t2.deviceId}`);
  await until(() => /is now verified/.test(lastSaid(conv)), "the verification");
  const before = conv.shown.length;
  bridge.runCommand(conv, `trust ${t2.deviceId}`);
  await until(() => conv.shown.length > before, "the answer");
  assert.match(lastSaid(conv), /device \d+ \(.*\) is already verified, so nothing changed/);
  assert.equal(storeOf(T1).trustOf(T2, fpOf(t2)), "verified");
});

/** test1, and carol's phone, whose first message test1 has read. */
async function withPhone() {
  const ctx = await setup({ jids: [T1] });
  const phone = createStore();
  const t1 = { jid: T1, store: ctx.storeOf(T1) };
  const deliver = (store, body) => ctx.accounts[T1].onMessageStanza(
    chatStanza(`${CAROL}/phone`, T1, withFallback(encryptedXml("oldmemo", store, { jid: CAROL, body }, t1))));
  deliver(phone, "hello");
  assert.deepEqual(bodies(ctx.accounts[T1]), ["hello"]);
  return { ...ctx, phone, deliver };
}

test("a changed key that arrives in an empty message is reported in the open chat, once", async () => {
  const { tb, accounts, phone, deliver } = await withPhone();
  const conv = tb.makeConversation(accounts[T1], CAROL);
  const fresh = reinstalled(phone);
  deliver(fresh, null);
  assert.equal(accounts[T1].received.length, 1, "the empty message itself isn't shown");
  assert.equal(said(conv).filter((t) => CHANGED.test(t)).length, 1);
  assert.ok(said(conv)[0].includes(fpOf(fresh)));
  deliver(fresh, "after");
  assert.equal(bodies(accounts[T1]).at(-1), "after");
});

test("with no open chat, the notice comes with the next message from the contact, also after a restart", async () => {
  const { accounts, phone, deliver, reconnect, storeOf } = await withPhone();
  const fresh = reinstalled(phone);
  deliver(fresh, null);
  assert.equal(storeOf(T1).deviceKey(CAROL, phone.deviceId), fpOf(fresh));
  await reconnect(T1);
  const t1 = { jid: T1, store: storeOf(T1) };
  const next = (body) => accounts[T1].onMessageStanza(chatStanza(`${CAROL}/phone`, T1, withFallback(encryptedXml("oldmemo", fresh, { jid: CAROL, body }, t1))));
  next("one");
  assert.match(bodies(accounts[T1]).at(-1), CHANGED);
  assert.match(bodies(accounts[T1]).at(-1), /\none$/);
  next("two");
  assert.equal(bodies(accounts[T1]).at(-1), "two", "once");
});

test("with no open chat, the notice comes with the next message to the contact", async () => {
  const { tb, server, accounts, phone, deliver } = await withPhone();
  const fresh = reinstalled(phone);
  server.put(CAROL, f.deviceListLocation("oldmemo").node, "current", f.buildDeviceList("oldmemo", [{ id: fresh.deviceId }]));
  deliver(fresh, null);
  const conv = tb.makeConversation(accounts[T1], CAROL);
  conv.dispatchMessage("reply");
  await until(() => conv.shown.some((m) => m.flags.outgoing || m.flags.error), "the reply");
  assert.equal(said(conv).filter((t) => CHANGED.test(t)).length, 1);
  assert.deepEqual(conv.shown.filter((m) => m.flags.outgoing).map((m) => m.text), ["reply"]);
});

test("notices kept for later are checked when a key store is loaded", () => {
  const store = createStore();
  store.keepNotice("Carol@Example.org/phone", "one");
  store.keepNotice(CAROL, "two");
  const loaded = reload(store);
  assert.deepEqual(loaded.takeNotices(CAROL), ["one", "two"]);
  assert.deepEqual(loaded.takeNotices(CAROL), []);
  assert.deepEqual(reload(loaded).takeNotices(CAROL), []);
  for (let i = 0; i < 50; i++) {
    store.keepNotice(CAROL, `n${i}`);
  }
  const kept = store.takeNotices(CAROL);
  assert.equal(kept.length, 10, "a contact can't fill the file");
  assert.equal(kept.at(-1), "n49");
  const old = store.toJSON();
  delete old.notices;
  assert.deepEqual(OmemoStore.fromJSON(old).takeNotices(CAROL), []);
  assert.throws(() => OmemoStore.fromJSON({ ...store.toJSON(), notices: [[CAROL, "text"]] }), /invalid/);
});
