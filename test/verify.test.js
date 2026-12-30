/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Easier verification: Thunderbird's own Verify Identity (the account
 * buddy hooks and the Encryption Status menu's verifyState/verification),
 * and /omemo verify with a pasted fingerprint or verification link.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { installBridge } from "../src/omemo/bridge.js";
import { verificationUri } from "../src/omemo/fingerprint.js";
import { createStore } from "../src/omemo/store.js";
import * as f from "../src/omemo/formats.js";
import { createFakePepServer } from "./fake-pep.js";
import { createFakeThunderbird } from "./fake-thunderbird.js";

const T1 = "test1@example.org";
const T2 = "test2@example.org";
const CAROL = "carol@example.org";
const NOBODY = "sms@example.org"; // never connects, so no OMEMO devices
const STATES = { NOT_SUPPORTED: 0, AVAILABLE: 1, ENABLED: 2, TRUSTED: 3 };

const tick = (ms = 5) => new Promise((r) => setTimeout(r, ms));

async function until(check, what) {
  for (let i = 0; i < 400; i++) {
    if (await check()) {
      return;
    }
    await tick();
  }
  assert.fail(`timed out waiting for ${what}`);
}

function memoryFile() {
  let text = null;
  return { read: async () => text, write: async (t) => { text = t; } };
}

/** test1 and test2 connected, and test1 has sent test2 one encrypted message. */
async function setup() {
  const server = createFakePepServer();
  const tb = createFakeThunderbird(server);
  const lines = [];
  const files = new Map();
  const bridge = installBridge({
    ...tb,
    setTimer: setTimeout,
    clearTimer: clearTimeout,
    appName: "Thunderbird",
    fileAccessFor: (jid) => {
      if (!files.has(jid)) {
        files.set(jid, memoryFile());
      }
      return files.get(jid);
    },
    log: (l) => lines.push(l),
    mode: "available",
    encryptionStates: STATES,
  });
  const accounts = {};
  for (const jid of [T1, T2, CAROL]) {
    accounts[jid] = tb.makeAccount(jid);
    accounts[jid].onConnection();
  }
  await until(() => [T1, T2, CAROL].every((j) => lines.some((l) => l.startsWith(`OMEMO ready for ${j}`))), "OMEMO to start");
  const conv = tb.makeConversation(accounts[T1], T2);
  conv.dispatchMessage("first");
  await until(() => accounts[T2].received.length === 1, "delivery");
  const t1 = bridge.accounts.get(accounts[T1]).store;
  const t2 = bridge.accounts.get(accounts[T2]).store;
  return { server, tb, bridge, accounts, conv, t1, t2, lines };
}

const fpOf = (store) => Array.from(store.identityKeyPair().publicKey.curve25519, (b) => b.toString(16).padStart(2, "0")).join("").match(/.{8}/g).join(" ");
const lastSaid = (conv) => conv.shown.filter((m) => m.flags.system).at(-1)?.text ?? "";

/** An oldmemo-only phone on test2's account that test1 knows about. */
function addPhone({ server, t1, t2 }) {
  const phone = createStore();
  server.put(T2, f.bundleLocation("oldmemo", phone.deviceId).node, "current", f.buildBundle("oldmemo", phone.bundle("oldmemo")));
  t1.setDevices("oldmemo", T2, [{ id: t2.deviceId }, { id: phone.deviceId }]);
  return phone;
}

// --- Thunderbird's Verify Identity ---

test("Verify Identity: the contact offers it, shows their device's fingerprint, and They match verifies it", async () => {
  const { tb, accounts, conv, t2 } = await setup();
  const buddy = tb.makeBuddy(accounts[T1], T2);
  assert.equal(await buddy.canVerifyIdentity(), true);
  assert.equal(await buddy.identityVerified(), false);
  assert.equal(conv.encryptionState, STATES.ENABLED);

  const v = await buddy._startVerification();
  assert.equal(v.challenge, fpOf(t2));
  assert.equal(v.subject, T2);
  assert.match(v.challengeDescription, new RegExp(`^Device ${t2.deviceId} of test2@example\\.org\\. Compare this`));
  v.handleResult(true);

  assert.equal(conv.encryptionState, STATES.TRUSTED, "the button reads Private");
  assert.equal(await buddy.identityVerified(), true);
  assert.equal(lastSaid(conv), `[OMEMO] test2@example.org's device ${t2.deviceId} (${fpOf(t2)}) is now verified.`);
  await assert.rejects(buddy._startVerification(), /no devices left to verify/);
});

test("Verify Identity isn't offered for a contact without OMEMO devices", async () => {
  const { tb, accounts } = await setup();
  assert.equal(await tb.makeBuddy(accounts[T1], NOBODY).canVerifyIdentity(), false);
});

test("They don't match: the device is distrusted, the chat says so, and messages go to the other devices only", async () => {
  const ctx = await setup();
  const { accounts, bridge, conv, t1, t2 } = ctx;
  const phone = addPhone(ctx);
  const v = await bridge.verification(conv);
  assert.equal(v.challenge, fpOf(t2), "the device heard from last comes first");
  v.handleResult(false);
  assert.equal(t1.trustOf(T2, fpOf(t2)), "distrusted");
  assert.match(lastSaid(conv), new RegExp(`device ${t2.deviceId} \\(${fpOf(t2)}\\) is now distrusted.*/omemo trust ${t2.deviceId} to undo`));

  conv.dispatchMessage("second");
  await until(() => accounts[T1].sent.filter((x) => x.startsWith("<message") && x.includes("<payload")).length === 2, "the second message");
  const second = accounts[T1].sent.filter((x) => x.startsWith("<message") && x.includes("<payload")).at(-1);
  assert.ok(second.includes(`rid="${phone.deviceId}"`), "the phone gets it");
  assert.ok(!second.includes(`rid="${t2.deviceId}"`), "the distrusted device doesn't");
  assert.equal((await bridge.verification(conv)).challenge, fpOf(phone), "and isn't offered again");
});

test("They don't match with no open chat: the chat says so with the next message", async () => {
  const { tb, accounts, conv, t1, t2 } = await setup();
  const v = await tb.makeBuddy(accounts[T1], T2)._startVerification();
  accounts[T1]._conv.delete(T2);
  v.handleResult(false);
  assert.equal(t1.trustOf(T2, fpOf(t2)), "distrusted");
  assert.equal(lastSaid(conv), "");
  const reopened = tb.makeConversation(accounts[T1], T2);
  reopened.dispatchMessage("second");
  await until(() => reopened.shown.some((m) => m.flags.error), "the answer");
  assert.match(reopened.shown[0].text, /is now distrusted, because you said its fingerprint doesn't match/);
});

test("several devices: one round each", async () => {
  const ctx = await setup();
  const { bridge, conv, t2 } = ctx;
  const phone = addPhone(ctx);
  const expected = new Set([fpOf(t2), fpOf(phone)]);

  const first = await bridge.verification(conv);
  assert.match(first.challengeDescription, /\(1 of 2 devices not verified yet\)/);
  assert.ok(expected.has(first.challenge));
  first.handleResult(true);
  assert.match(lastSaid(conv), /is now verified\. 1 more of their devices to go: choose Verify Identity again\.$/);
  assert.equal(conv.encryptionState, STATES.ENABLED, "not all verified yet");

  const second = await bridge.verification(conv);
  assert.ok(expected.has(second.challenge));
  assert.notEqual(second.challenge, first.challenge);
  assert.doesNotMatch(second.challengeDescription, /\(1 of/); // a device number can end in 1
  second.handleResult(true);
  assert.equal(conv.encryptionState, STATES.TRUSTED);
});

test("a key that changes during the comparison isn't verified", async () => {
  const { bridge, conv, t1, t2 } = await setup();
  const v = await bridge.verification(conv);
  t1.setDeviceKey(T2, t2.deviceId, "00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000");
  v.handleResult(true);
  assert.match(lastSaid(conv), /key changed while you were comparing/);
  assert.notEqual(t1.trustOf(T2, fpOf(t2)), "verified");
});

test("verifyState: none without OMEMO devices or outside XMPP chats, then unverified, then verified", async () => {
  const { tb, bridge, accounts, conv } = await setup();
  assert.equal(await bridge.verifyState(tb.makeConversation(accounts[T1], NOBODY)), "none");
  assert.equal(await bridge.verifyState({ name: "room@muc" }), "none");
  await assert.rejects(bridge.verification({ name: "room@muc" }), /one-to-one/);
  assert.equal(await bridge.verifyState(conv), "unverified");
  (await bridge.verification(conv)).handleResult(true);
  assert.equal(await bridge.verifyState(conv), "verified");
});

// --- /omemo verify with a pasted fingerprint or link ---

test("/omemo verify <fingerprint>: no device number; spaces, capitals and the 05 prefix are fine", async () => {
  const { bridge, conv, t2 } = await setup();
  bridge.runCommand(conv, `verify 05${fpOf(t2).replace(/ /g, "").toUpperCase()}`);
  await until(() => /now verified/.test(lastSaid(conv)), "the verification");
  assert.equal(lastSaid(conv), `[OMEMO] test2@example.org's device ${t2.deviceId} (${fpOf(t2)}) is now verified.`);
  assert.equal(conv.encryptionState, STATES.TRUSTED);
});

test("/omemo verify <fingerprint> works for the contact's not-yet-heard-from phone", async () => {
  const ctx = await setup();
  const phone = addPhone(ctx);
  ctx.bridge.runCommand(ctx.conv, `verify ${fpOf(phone)}`);
  await until(() => /now verified/.test(lastSaid(ctx.conv)), "the verification");
  assert.equal(ctx.t1.trustOf(T2, fpOf(phone)), "verified");
});

test("/omemo verify: a fingerprint no device has, or text that isn't one, verifies nothing", async () => {
  const { bridge, conv } = await setup();
  bridge.runCommand(conv, `verify ${"ab".repeat(32)}`);
  await until(() => /None of/.test(lastSaid(conv)), "the answer");
  assert.match(lastSaid(conv), /None of test2@example\.org's devices \(or yours\) has that fingerprint\. Nothing was verified\./);
  bridge.runCommand(conv, "verify hello");
  assert.match(lastSaid(conv), /isn't a fingerprint/);
  assert.equal(conv.encryptionState, STATES.ENABLED);
});

test("/omemo verify <link>: the Conversations-style link verifies; a wrong key or another person's link doesn't", async () => {
  const { bridge, conv, t1, t2 } = await setup();
  const wrong = verificationUri(T2, [{ deviceId: t2.deviceId, fingerprint: "cd".repeat(32) }]);
  bridge.runCommand(conv, `verify ${wrong}`);
  await until(() => /doesn't match/.test(lastSaid(conv)), "the mismatch");
  assert.notEqual(t1.trustOf(T2, fpOf(t2)), "verified");

  bridge.runCommand(conv, `verify ${verificationUri(CAROL, [{ deviceId: 1, fingerprint: fpOf(t2) }])}`);
  assert.match(lastSaid(conv), /That link is for carol@example\.org, not test2@example\.org/);

  bridge.runCommand(conv, "verify xmpp:test2@example.org?join");
  assert.match(lastSaid(conv), /isn't a verification link/);

  bridge.runCommand(conv, `verify ${verificationUri(T2, [{ deviceId: t2.deviceId, fingerprint: fpOf(t2) }])}`);
  await until(() => /now verified/.test(lastSaid(conv)), "the verification");
  assert.equal(conv.encryptionState, STATES.TRUSTED);
});

test("uninstall takes the Verify Identity hooks off the contact", async () => {
  const { tb, bridge } = await setup();
  const proto = tb.xmppBase.XMPPAccountBuddyPrototype;
  assert.equal(typeof proto._startVerification, "function");
  await bridge.uninstall();
  assert.equal(proto._startVerification, null);
  assert.equal(Object.prototype.hasOwnProperty.call(proto, "_identityVerified"), true, "Thunderbird's own one is back");
  assert.equal(await proto._identityVerified(), false);
});
