/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Device list notices: one that carries no list says nothing about the
 * devices, so the list is read from the server; and a new device on our own
 * account is announced to the user.
 */

import test from "node:test";
import assert from "node:assert/strict";
import * as f from "../src/omemo/formats.js";
import { parseEvent } from "../src/omemo/pep.js";
import { parseXml, serialize } from "../src/omemo/xml.js";
import { createStore } from "../src/omemo/store.js";
import { createOmemoAccount } from "../src/omemo/account.js";
import { createFakePepServer } from "./fake-pep.js";
import { parseToXmlNode } from "./fake-thunderbird.js";
import { T1, CAROL, STATES, setup, until, tick, said, errors, fpOf, memoryFile, publishPhone, messagesOf } from "./two-accounts.js";

const NODE = Object.fromEntries(["oldmemo", "twomemo"].map((ns) => [ns, f.deviceListLocation(ns).node]));
const NEW = /has a new device/;

const noticeXml = (from, ns, content) => `<message xmlns="jabber:client" from="${from}" type="headline">` +
  `<event xmlns="http://jabber.org/protocol/pubsub#event"><items node="${NODE[ns]}">${content}</items></event></message>`;
const withList = (ns, ids) => `<item id="current">${serialize(f.buildDeviceList(ns, ids.map((id) => ({ id }))))}</item>`;
const WITHOUT_LIST = ["", `<item id="current"/>`, `<retract id="current"/>`];

const putList = (server, jid, ns, ids) => server.put(jid, NODE[ns], "current", f.buildDeviceList(ns, ids.map((id) => ({ id }))));
const listOn = (server, jid, ns) => f.parseDeviceList(ns, parseXml(server.accounts.get(jid).get(NODE[ns]).items.get("current"))).map((d) => d.id);

/** An account as the bridge makes it, started. `fetching` can replace its device list requests. */
async function started(server, { file = memoryFile(), before = () => {} } = {}) {
  const announced = [];
  const control = { fetching: null };
  const connect = server.connect(T1);
  const omemo = createOmemoAccount({
    jid: T1,
    sendIq: (iq) => {
      const text = serialize(iq);
      return control.fetching && text.includes('type="get"') && text.includes("evice") ? control.fetching(iq, connect) : connect(iq);
    },
    fileAccess: file,
    onNewOwnDevice: (device) => announced.push(device.id),
    saverOptions: { setTimer: () => 0, clearTimer: () => {} },
  });
  await before(omemo);
  await omemo.start();
  return { omemo, announced, control, file, notice: (from, ns, content) => omemo.handleEvent(parseEvent(parseXml(noticeXml(from, ns, content)))) };
}

test("a contact's notice without a list: the list we know stays, and is fetched again before it's used", async () => {
  for (const content of WITHOUT_LIST) {
    const server = createFakePepServer();
    const { omemo, notice } = await started(server);
    putList(server, CAROL, "twomemo", [5, 6]);
    await omemo.getDevices("twomemo", CAROL);
    putList(server, CAROL, "twomemo", [6, 7]);
    assert.equal(await notice(CAROL, "twomemo", content), true);
    assert.deepEqual(omemo.store.devices("twomemo", CAROL).map((d) => d.id), [5, 6], content);
    assert.deepEqual((await omemo.getDevices("twomemo", CAROL)).map((d) => d.id), [6, 7], content);
  }
});

test("a notice about our own list without a list: our other devices stay on it", async () => {
  for (const content of WITHOUT_LIST) {
    const server = createFakePepServer();
    putList(server, T1, "oldmemo", [111]);
    const { omemo, notice } = await started(server);
    const me = omemo.store.deviceId;
    await notice(T1, "oldmemo", content);
    assert.deepEqual(listOn(server, T1, "oldmemo"), [111, me], content);
    assert.deepEqual(omemo.store.devices("oldmemo", T1).map((d) => d.id), [111, me], content);

    // The list on the server lost our device: it's put back beside the others.
    putList(server, T1, "oldmemo", [111, 222]);
    await notice(T1, "oldmemo", content);
    assert.deepEqual(listOn(server, T1, "oldmemo"), [111, 222, me], content);
  }
});

test("our own list can't be read after such a notice: nothing is published or changed", async () => {
  const server = createFakePepServer();
  putList(server, T1, "oldmemo", [111]);
  const { omemo, notice, control } = await started(server);
  const me = omemo.store.deviceId;
  putList(server, T1, "oldmemo", [111, 222]);
  control.fetching = async () => {
    throw new Error("timed out");
  };
  await notice(T1, "oldmemo", "");
  assert.deepEqual(listOn(server, T1, "oldmemo"), [111, 222]);
  assert.deepEqual(omemo.store.devices("oldmemo", T1).map((d) => d.id), [111, me]);
});

test("a notice with a list that arrives while our own list is being read counts", async () => {
  const server = createFakePepServer();
  putList(server, T1, "oldmemo", [111]);
  const { omemo, notice, control } = await started(server);
  const me = omemo.store.deviceId;
  let answer;
  const asked = new Promise((resolve) => {
    control.fetching = async (iq, connect) => {
      const reply = await connect(iq);
      await new Promise((r) => {
        answer = r;
        resolve();
      });
      return reply;
    };
  });
  const first = notice(T1, "oldmemo", "");
  await Promise.race([asked, tick(500)]);
  assert.ok(answer, "our list is asked for");
  putList(server, T1, "oldmemo", [111, 222, me]);
  await notice(T1, "oldmemo", withList("oldmemo", [111, 222, me]));
  answer();
  await first;
  assert.deepEqual(omemo.store.devices("oldmemo", T1).map((d) => d.id), [111, 222, me]);
  assert.deepEqual(listOn(server, T1, "oldmemo"), [111, 222, me]);

  // One for the other kind of list doesn't.
  putList(server, T1, "oldmemo", [111, 222, 333]);
  answer = null;
  const second = notice(T1, "oldmemo", "");
  await until(() => answer, "the question");
  await notice(T1, "twomemo", withList("twomemo", [me]));
  answer();
  await second;
  assert.deepEqual(listOn(server, T1, "oldmemo"), [111, 222, 333, me]);
});

// --- our own account's new devices ---

test("a new device on our own list is announced once, whichever list it's on; the ones from before we came aren't", async () => {
  const server = createFakePepServer();
  putList(server, T1, "oldmemo", [111]);
  putList(server, T1, "twomemo", [112]);
  const { omemo, announced, notice, file } = await started(server);
  const me = omemo.store.deviceId;
  assert.deepEqual(announced, [], "the first setup");
  await notice(T1, "oldmemo", withList("oldmemo", [111, me, 333]));
  assert.deepEqual(announced, [333]);
  await notice(T1, "twomemo", withList("twomemo", [112, me, 333, 111]));
  await notice(T1, "oldmemo", withList("oldmemo", [111, 333]));
  assert.deepEqual(announced, [333]);
  await omemo.stop();

  // One that was added while we were offline.
  putList(server, T1, "oldmemo", [111, me, 333, 444]);
  const again = await started(server, { file });
  assert.deepEqual(again.announced, [444]);
  await again.omemo.stop();
  const third = await started(server, { file });
  assert.deepEqual(third.announced, []);
});

test("the open chats say that our account has a new device, and /omemo distrust leaves it out", async () => {
  const { server, tb, accounts, storeOf, bridge } = await setup({ jids: [T1] });
  const phone = createStore();
  publishPhone(server, CAROL, phone);
  const conv = tb.makeConversation(accounts[T1], CAROL);
  const lock = conv.encryptionState;
  const fresh = createStore();
  const push = () => accounts[T1].onMessageStanza(parseToXmlNode(noticeXml(T1, "oldmemo", withList("oldmemo", [storeOf(T1).deviceId, fresh.deviceId]))));
  publishPhone(server, T1, fresh, [{ id: storeOf(T1).deviceId }]);
  push();
  push();
  await until(() => said(conv).some((t) => NEW.test(t)), "the notice");
  await tick(20);
  const notices = said(conv).filter((t) => NEW.test(t));
  assert.equal(notices.length, 1);
  assert.match(notices[0], new RegExp(`test1@example\\.org has a new device: ${fresh.deviceId}\\b.*/omemo distrust ${fresh.deviceId}\\b.*password`));
  assert.ok([lock, STATES.ENABLED].includes(conv.encryptionState), "the lock isn't affected");

  // /omemo shows its fingerprint for comparing.
  bridge.runCommand(conv, "status");
  await until(() => said(conv).some((t) => t.includes("Your other devices") && t.includes(fpOf(fresh))), "the status");

  const send = async (text) => {
    const before = messagesOf(accounts[T1]).length;
    conv.dispatchMessage(text);
    await until(() => messagesOf(accounts[T1]).length > before, text);
    assert.deepEqual(errors(conv), []);
    return messagesOf(accounts[T1]).at(-1);
  };
  assert.ok((await send("one")).includes(`rid="${fresh.deviceId}"`), "trusted automatically, as before");
  bridge.runCommand(conv, `distrust ${fresh.deviceId}`);
  await until(() => said(conv).some((t) => /is now distrusted/.test(t)), "the distrust");
  assert.equal((await send("two")).includes(`rid="${fresh.deviceId}"`), false);
});

test("with no open chat, the notice about a new device of ours comes with the next message, also after a restart", async () => {
  const { server, tb, accounts, storeOf, reconnect } = await setup({ jids: [T1] });
  const phone = createStore();
  publishPhone(server, CAROL, phone);
  publishPhone(server, T1, createStore(), [{ id: storeOf(T1).deviceId }]);
  await reconnect(T1);
  await reconnect(T1);
  const conv = tb.makeConversation(accounts[T1], CAROL);
  conv.dispatchMessage("hello");
  await until(() => conv.shown.some((m) => m.flags.outgoing || m.flags.error), "the message");
  assert.equal(said(conv).filter((t) => NEW.test(t)).length, 1);
});

test("if one of our own devices is verified, the notice says the new one isn't written to until it's checked", async () => {
  const { server, tb, accounts, storeOf } = await setup({ jids: [T1] });
  const conv = tb.makeConversation(accounts[T1], CAROL);
  storeOf(T1).setTrust(T1, fpOf(createStore()), "verified");
  const fresh = createStore();
  publishPhone(server, T1, fresh, [{ id: storeOf(T1).deviceId }]);
  accounts[T1].onMessageStanza(parseToXmlNode(noticeXml(T1, "oldmemo", withList("oldmemo", [storeOf(T1).deviceId, fresh.deviceId]))));
  await until(() => said(conv).some((t) => NEW.test(t)), "the notice");
  await tick(20);
  assert.equal(said(conv).filter((t) => NEW.test(t)).length, 1, "one notice, not two");
  assert.match(said(conv).find((t) => NEW.test(t)), new RegExp(`aren't encrypted to it until .*/omemo verify ${fresh.deviceId}`));
});
