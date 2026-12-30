/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * A session that can't read a device's messages any more is replaced with a
 * new one, by itself (now and then, not for every message) or with
 * /omemo reset.
 */

import test from "node:test";
import assert from "node:assert/strict";
import * as f from "../src/omemo/formats.js";
import * as doubleRatchet from "../src/crypto/double-ratchet.js";
import { parseXml } from "../src/omemo/xml.js";
import { createStore } from "../src/omemo/store.js";
import { decryptMessage } from "../src/omemo/messages.js";
import { T1, T2, CAROL, setup, until, tick, bodies, said, lastSaid, fpOf, encryptedXml, chatStanza, carbonStanza, withFallback, reinstalled } from "./two-accounts.js";

const MINUTE = 60 * 1000;
const UNREADABLE = /^\[OMEMO\] This message couldn't be decrypted/;
const STARTED = /Started a new encrypted session with/;

const messagesOf = (account) => account.sent.filter((x) => x.startsWith("<message"));
const emptyOnes = (account) => messagesOf(account).filter((x) => !x.includes("<payload"));

/** Two accounts that have written to each other, and a clock for the waits. */
async function chatting() {
  const time = { now: Date.parse("2026-12-29T12:00:00Z") };
  const ctx = await setup({ now: () => time.now });
  const conv1 = ctx.tb.makeConversation(ctx.accounts[T1], T2);
  const conv2 = ctx.tb.makeConversation(ctx.accounts[T2], T1);
  conv1.dispatchMessage("one");
  await until(() => ctx.accounts[T2].received.length === 1, "the first message");
  await until(() => emptyOnes(ctx.accounts[T2]).length === 1, "its confirmation");
  conv2.dispatchMessage("two");
  await until(() => ctx.accounts[T1].received.length === 1, "the answer");
  return { ...ctx, conv1, conv2, time };
}

/** test2 encrypts this many messages for test1 that never arrive. */
function loseMessages({ storeOf }, count) {
  const store = storeOf(T2);
  const id = storeOf(T1).deviceId;
  const session = store.session("twomemo", T1, id);
  for (let i = 0; i < count; i++) {
    doubleRatchet.encrypt(session.state, new Uint8Array(48));
  }
  store.setSession("twomemo", T1, id, session);
}

/** One message from test2, and what test1 showed for it. */
async function fromT2({ accounts, conv2 }, text) {
  const before = accounts[T1].received.length;
  conv2.dispatchMessage(text);
  await until(() => accounts[T1].received.length > before, `"${text}"`);
  return bodies(accounts[T1]).at(-1);
}

/** Publishes a phone (older OMEMO) as `jid`'s only device. */
function publishPhone(server, jid, phone, others = []) {
  server.put(jid, f.deviceListLocation("oldmemo").node, "current", f.buildDeviceList("oldmemo", [...others, { id: phone.deviceId }]));
  server.put(jid, f.bundleLocation("oldmemo", phone.deviceId).node, "current", f.buildBundle("oldmemo", phone.bundle("oldmemo")));
}

/** What `phone` reads in a stanza we sent. */
function readBy(phone, jid, xml) {
  const element = parseXml(xml).children.find((c) => c.name === "encrypted" && c.ns === f.NS.oldmemo);
  return decryptMessage(phone, f.parseEncrypted(element), { ourJid: jid, sender: `${T1}/Thunderbird` });
}

test("after more than 1000 messages that never arrived, the chat works again from the next message on", async () => {
  const ctx = await chatting();
  loseMessages(ctx, 1200);
  assert.match(await fromT2(ctx, "too far ahead"), UNREADABLE);
  await until(() => STARTED.test(lastSaid(ctx.conv1)), "the new session");
  assert.match(lastSaid(ctx.conv1), new RegExp(`test2@example\\.org's device ${ctx.storeOf(T2).deviceId}\\b.*send it again`));
  await until(() => emptyOnes(ctx.accounts[T2]).length === 2, "test2's confirmation");
  assert.equal(await fromT2(ctx, "readable"), "readable");
  ctx.conv1.dispatchMessage("and back");
  await until(() => bodies(ctx.accounts[T2]).at(-1) === "and back", "the way back");
});

test("a key file from before the last messages: the chat works again from the next message on", async () => {
  const ctx = await chatting();
  const { accounts, files, conv1, storeOf } = ctx;
  const old = JSON.stringify(storeOf(T1).toJSON());
  for (let i = 0; i < 2; i++) {
    conv1.dispatchMessage(`t1 ${i}`);
    await until(() => bodies(accounts[T2]).at(-1) === `t1 ${i}`, "test2's copy");
    await fromT2(ctx, `t2 ${i}`);
  }
  accounts[T1]._disconnect();
  await tick(20);
  await files.get(T1).write(old);
  const ready = () => ctx.lines.filter((l) => l.startsWith(`OMEMO ready for ${T1}`)).length;
  accounts[T1].onConnection();
  await until(() => ready() === 2, "OMEMO to start again");

  assert.match(await fromT2(ctx, "lost"), UNREADABLE);
  await until(() => STARTED.test(lastSaid(conv1)), "the new session");
  await until(() => emptyOnes(accounts[T2]).length === 2, "test2's confirmation");
  assert.equal(await fromT2(ctx, "readable"), "readable");
});

test("many unreadable messages start one new session, and the next one only after a wait that grows", async () => {
  const ctx = await chatting();
  const { accounts, storeOf, time, lines } = ctx;
  const t1 = { jid: T1, store: storeOf(T1) };
  // Someone else's keys under test2's device number, without a key exchange.
  const other = reinstalled(storeOf(T2));
  const unreadable = () => {
    const xml = encryptedXml("twomemo", other, { jid: T2, body: "x" }, t1).replace(/ kex="true"/, "");
    accounts[T1].onMessageStanza(chatStanza(`${T2}/x`, T1, withFallback(xml)));
    assert.match(bodies(accounts[T1]).at(-1), UNREADABLE);
  };
  const started = () => lines.filter((l) => /^started a new twomemo session with test2/.test(l)).length;
  for (let i = 0; i < 5; i++) {
    unreadable();
  }
  await until(() => started() === 1, "a new session");
  time.now += 9 * MINUTE;
  unreadable();
  await tick(50);
  assert.equal(started(), 1, "not again within ten minutes");
  time.now += 2 * MINUTE;
  unreadable();
  await until(() => started() === 2, "another try");
  time.now += 11 * MINUTE;
  unreadable();
  await tick(50);
  assert.equal(started(), 2, "nothing was read in between, so the wait is longer now");
  time.now += 10 * MINUTE;
  unreadable();
  await until(() => started() === 3, "a third try");
  // The real device is still understood.
  await tick(50);
  assert.equal(await fromT2(ctx, "still here"), "still here");
});

test("a repeated message doesn't start a new session, nor does a device that isn't on the sender's list", async () => {
  const ctx = await chatting();
  const { accounts, storeOf, lines } = ctx;
  const original = messagesOf(accounts[T2]).at(-1);
  const element = /<encrypted.*<\/encrypted>/s.exec(original)[0];
  accounts[T1].onMessageStanza(chatStanza(`${T2}/Thunderbird`, T1, withFallback(element)));
  assert.match(bodies(accounts[T1]).at(-1), UNREADABLE);

  const unlisted = createStore();
  const xml = encryptedXml("oldmemo", unlisted, { jid: CAROL, body: "x" }, { jid: T1, store: storeOf(T1) }).replace(/ prekey="true"/, "");
  accounts[T1].onMessageStanza(chatStanza(`${CAROL}/x`, T1, withFallback(xml)));
  assert.match(bodies(accounts[T1]).at(-1), /there's no session/);
  await tick(50);
  assert.equal(lines.some((l) => /^started a new/.test(l)), false);
  assert.equal(emptyOnes(accounts[T1]).length, 0);
});

test("however many devices send unreadable messages, only a few new sessions are started at a time", async () => {
  const { server, accounts, storeOf, lines } = await setup({ jids: [T1] });
  const t1 = { jid: T1, store: storeOf(T1) };
  const phones = Array.from({ length: 13 }, () => createStore());
  phones.forEach((phone, i) => {
    const jid = `c${i}@example.org`;
    publishPhone(server, jid, phone);
    const xml = encryptedXml("oldmemo", phone, { jid, body: "x" }, t1).replace(/ prekey="true"/, "");
    accounts[T1].onMessageStanza(chatStanza(`${jid}/x`, T1, withFallback(xml)));
  });
  const started = () => lines.filter((l) => /^started a new oldmemo session/.test(l)).length;
  await until(() => started() === 10, "ten new sessions");
  await tick(50);
  assert.equal(started(), 10);
});

test("two devices that picked the same one-time key: the second one gets a new session", async () => {
  const { server, accounts, storeOf, tb } = await setup({ jids: [T1] });
  const conv = tb.makeConversation(accounts[T1], CAROL);
  const t1 = { jid: T1, store: storeOf(T1) };
  const [first, second] = [createStore(), createStore()];
  publishPhone(server, CAROL, second);
  // Both fetched the bundle at the same time and drew the same key.
  const bundle = t1.store.bundle("oldmemo");
  const sameKey = { jid: T1, store: { deviceId: t1.store.deviceId, bundle: () => ({ ...bundle, preKeys: bundle.preKeys.slice(0, 1) }) } };
  const deliver = (store, jid, body) => accounts[T1].onMessageStanza(
    chatStanza(`${jid}/phone`, T1, withFallback(encryptedXml("oldmemo", store, { jid, body }, sameKey))));
  deliver(first, "dave@example.org", "hi from dave");
  deliver(second, CAROL, "hi from carol");
  assert.equal(bodies(accounts[T1])[0], "hi from dave");
  assert.match(bodies(accounts[T1])[1], /one-time key that's already used/);
  await until(() => STARTED.test(lastSaid(conv)), "the new session");

  assert.equal(readBy(second, CAROL, messagesOf(accounts[T1]).at(-1)).sessionStarted, true);
  deliver(second, CAROL, "once more");
  assert.equal(bodies(accounts[T1]).at(-1), "once more");
});

test("our own phone's copies are repaired too", async () => {
  const { server, accounts, storeOf } = await setup({ jids: [T1] });
  const phone = createStore();
  const t1 = { jid: T1, store: storeOf(T1) };
  publishPhone(server, T1, phone, [{ id: t1.store.deviceId }]);
  t1.store.setDevices("oldmemo", T1, [{ id: t1.store.deviceId }, { id: phone.deviceId }]);
  const copy = (body, change = (x) => x) => accounts[T1].onMessageStanza(carbonStanza("sent", {
    outer: T1, to: T1, inner: `from="${T1}/phone" to="${CAROL}"`,
    content: withFallback(change(encryptedXml("oldmemo", phone, { jid: T1, body }, t1))),
  }));
  copy("unreadable", (x) => x.replace(/ prekey="true"/, ""));
  assert.match(bodies(accounts[T1]).at(-1) ?? accounts[T1].received.at(-1).xml, /OMEMO/);
  await until(() => emptyOnes(accounts[T1]).length === 1, "the new session");
  assert.match(emptyOnes(accounts[T1])[0], new RegExp(`to="${T1}"`));
  assert.equal(readBy(phone, T1, emptyOnes(accounts[T1])[0]).sessionStarted, true);
  copy("readable");
  assert.match(accounts[T1].received.at(-1).xml, /<body>readable<\/body>/);
});

test("no new session by itself with a device that isn't trusted, or whose published key isn't the one we know", async () => {
  for (const how of ["distrusted", "other key"]) {
    const ctx = await chatting();
    const { server, bridge, storeOf, conv1, lines, accounts } = ctx;
    const t2 = storeOf(T2);
    if (how === "distrusted") {
      bridge.runCommand(conv1, `distrust ${t2.deviceId}`);
      await until(() => /now distrusted/.test(lastSaid(conv1)), "the distrust");
    } else {
      const { node, itemId } = f.bundleLocation("twomemo", t2.deviceId);
      server.put(T2, node, itemId, f.buildBundle("twomemo", createStore().bundle("twomemo")));
    }
    loseMessages(ctx, 1200);
    assert.match(await fromT2(ctx, "too far ahead"), UNREADABLE);
    await until(() => lines.some((l) => /^no new twomemo session with test2/.test(l)), "the decision");
    assert.equal(emptyOnes(accounts[T1]).length, 0, how);
    assert.equal(storeOf(T1).deviceKey(T2, t2.deviceId), fpOf(t2), "the key we know stays");
  }
});

// --- /omemo reset ---

test("/omemo reset starts a new session with a device, and both sides go on", async () => {
  const ctx = await chatting();
  const { bridge, accounts, storeOf, conv1 } = ctx;
  const id = storeOf(T2).deviceId;
  const before = storeOf(T1).session("twomemo", T2, id);
  bridge.runCommand(conv1, `reset ${id}`);
  await until(() => STARTED.test(lastSaid(conv1)), "the answer");
  await until(() => emptyOnes(accounts[T2]).length === 2, "test2's confirmation");
  assert.notDeepEqual(storeOf(T1).session("twomemo", T2, id).state.rootKey, before.state.rootKey);
  conv1.dispatchMessage("new session");
  await until(() => bodies(accounts[T2]).at(-1) === "new session", "test2's copy");
  assert.equal(await fromT2(ctx, "works"), "works");
  bridge.runCommand(conv1, `reset ${id}`);
  await until(() => said(conv1).filter((t) => STARTED.test(t)).length === 2, "again at once: the user decides");
});

test("/omemo reset says what's missing: a number, a known device, its published keys, or trust", async () => {
  const { bridge, accounts, storeOf, conv1, server } = await chatting();
  const id = storeOf(T2).deviceId;
  bridge.runCommand(conv1, "reset");
  assert.match(lastSaid(conv1), /Add a device number: \/omemo reset <device>/);
  bridge.runCommand(conv1, "reset 12345");
  assert.match(lastSaid(conv1), /There's no device 12345/);
  bridge.runCommand(conv1, `distrust ${id}`);
  await until(() => /now distrusted/.test(lastSaid(conv1)), "the distrust");
  const saved = JSON.stringify(storeOf(T1).toJSON().sessions);
  bridge.runCommand(conv1, `reset ${id}`);
  await until(() => /isn't trusted/.test(lastSaid(conv1)), "the refusal");
  bridge.runCommand(conv1, `trust ${id}`);
  await until(() => /now approved/.test(lastSaid(conv1)), "the approval");
  server.accounts.get(T2).get(f.bundleLocation("twomemo", id).node).items.clear();
  server.accounts.get(T2).delete(f.bundleLocation("oldmemo", id).node);
  bridge.runCommand(conv1, `reset ${id}`);
  await until(() => /hasn't published its keys/.test(lastSaid(conv1)), "the other refusal");
  assert.equal(JSON.stringify(storeOf(T1).toJSON().sessions), saved, "the session stays");
  assert.equal(emptyOnes(accounts[T1]).length, 0);
});

// --- the key file ---

test("keys that can't be saved: the open chats say so once, and again when it works", async () => {
  const { tb, accounts, files, storeOf, bridge } = await setup({ jids: [T1] });
  const conv = tb.makeConversation(accounts[T1], CAROL);
  const file = files.get(T1);
  const write = file.write;
  file.write = async () => {
    throw new Error("disk full");
  };
  storeOf(T1).removePreKey("twomemo", 1);
  await bridge.saveAll();
  storeOf(T1).removePreKey("twomemo", 2);
  await bridge.saveAll();
  const warnings = said(conv).filter((t) => /couldn't be saved/.test(t));
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /encryption keys for test1@example\.org couldn't be saved \(disk full\)/);
  file.write = write;
  await bridge.saveAll();
  assert.match(lastSaid(conv), /encryption keys for test1@example\.org are saved again/);
});
