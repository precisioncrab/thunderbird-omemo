/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Trust comes first: we go on writing to the key the user trusts until they
 * trust another one for that device, and verifying a device by its number
 * means the fingerprint the user was shown.
 */

import test from "node:test";
import assert from "node:assert/strict";
import * as f from "../src/omemo/formats.js";
import { parseXml } from "../src/omemo/xml.js";
import { createStore, OmemoStore, MAX_REPLACED_SESSIONS } from "../src/omemo/store.js";
import { encryptMessage, decryptMessage } from "../src/omemo/messages.js";
import { T1, CAROL, setup, until, tick, bodies, errors, said, lastSaid, fpOf, bundleOf, reinstalled, encryptedXml, chatStanza, withFallback, publishPhone, readBy, messagesOf, emptyOnes } from "./two-accounts.js";

const NOT_TRUSTED = /This message came from a device you don't trust/;
const CHANGED = /security key of carol@example\.org's device \d+ has changed/;

/** test1 with an open chat with carol, whose phone is published. */
async function withCarol() {
  const ctx = await setup({ jids: [T1] });
  const { server, tb, accounts, bridge, storeOf } = ctx;
  const phone = createStore();
  publishPhone(server, CAROL, phone);
  const conv = tb.makeConversation(accounts[T1], CAROL);
  const t1 = { jid: T1, store: storeOf(T1) };
  /** A message from a device of carol's; `change` edits its XML. */
  const deliver = (store, body, change = (x) => x) => {
    accounts[T1].onMessageStanza(chatStanza(`${CAROL}/phone`, T1,
      withFallback(change(encryptedXml("oldmemo", store, { jid: CAROL, body }, t1)))));
    return bodies(accounts[T1]).at(-1);
  };
  /** Sends a message and returns its stanza. */
  const send = async (text) => {
    const before = conv.shown.filter((m) => m.flags.outgoing || m.flags.error).length;
    conv.dispatchMessage(text);
    await until(() => conv.shown.filter((m) => m.flags.outgoing || m.flags.error).length > before, `"${text}" to go out`);
    assert.deepEqual(errors(conv), []);
    return messagesOf(accounts[T1]).at(-1);
  };
  const run = async (command, answer) => {
    const before = said(conv).length;
    bridge.runCommand(conv, command);
    await until(() => said(conv).slice(before).some((t) => answer.test(t)), `the answer to ${command}`);
  };
  return { ...ctx, conv, phone, t1: t1.store, deliver, send, run };
}

/** The same, after a first exchange, with the phone verified. */
async function withVerifiedPhone() {
  const ctx = await withCarol();
  assert.equal(ctx.deliver(ctx.phone, "hello"), "hello");
  assert.equal(readBy(ctx.phone, CAROL, await ctx.send("hi")).body, "hi");
  await ctx.run(`verify ${ctx.phone.deviceId} ${fpOf(ctx.phone)}`, /is now verified/);
  return ctx;
}

test("a new key for a verified device: messages keep going to the verified key until the user decides", async () => {
  const { phone, deliver, send, conv, accounts, t1 } = await withVerifiedPhone();
  const other = reinstalled(phone);
  const confirmations = emptyOnes(accounts[T1]).length;
  assert.match(deliver(other, "it's me"), NOT_TRUSTED);
  assert.match(bodies(accounts[T1]).at(-1), CHANGED);
  assert.equal(emptyOnes(accounts[T1]).length, confirmations, "nothing is sent to the new key");

  const xml = await send("for carol");
  assert.equal(readBy(phone, CAROL, xml).body, "for carol");
  assert.throws(() => readBy(other, CAROL, xml));
  assert.equal(t1.trustOf(CAROL, fpOf(other)), "undecided");

  // The verified phone goes on as before, without a warning about its key.
  const notices = said(conv).length;
  assert.equal(deliver(phone, "still here"), "still here");
  assert.equal(said(conv).length, notices);
  assert.equal(t1.deviceKey(CAROL, phone.deviceId), fpOf(phone));
  assert.equal(readBy(phone, CAROL, await send("good")).body, "good");
});

test("a new key for a verified device is reported, and changes nothing else, also if its message can't be read", async () => {
  const { phone, deliver, send, conv, t1 } = await withVerifiedPhone();
  const other = reinstalled(phone);
  const broken = deliver(other, "x", (xml) => xml.replace(/(<payload>)(.)/, (_, tag, c) => `${tag}${c === "A" ? "B" : "A"}`));
  assert.match(broken, /text couldn't be decrypted/);
  assert.ok(said(conv).some((t) => CHANGED.test(t) && t.includes(fpOf(other))), "the changed key is reported");
  assert.equal(t1.trustOf(CAROL, fpOf(phone)), "verified");
  assert.equal(readBy(phone, CAROL, await send("for carol")).body, "for carol");
});

test("any number of new keys for a verified device leave its own sessions in place", async () => {
  const { phone, deliver, send, t1 } = await withVerifiedPhone();
  const { deviceId } = phone;
  // A session a newer one replaced, with a message still under way on it.
  const late = encryptedXml("oldmemo", phone, { jid: CAROL, body: "late" }, { jid: T1, store: t1 });
  phone.deleteSession("oldmemo", T1, t1.deviceId);
  assert.equal(deliver(phone, "newer"), "newer");
  for (let i = 0; i < MAX_REPLACED_SESSIONS + 2; i++) {
    assert.match(deliver(reinstalled(phone), `m${i}`), NOT_TRUSTED);
  }
  assert.ok(t1.sessions("oldmemo", CAROL, deviceId).length <= MAX_REPLACED_SESSIONS + 1);
  assert.equal(readBy(phone, CAROL, await send("one")).body, "one");
  const result = decryptMessage(t1, f.parseEncrypted(parseXml(late)), { ourJid: T1, sender: CAROL });
  assert.equal(result.body, "late");
});

test("a contact who really reinstalled: once the user verifies the new key, messages go to it", async () => {
  for (const verb of ["verify", "trust", "paste"]) {
    const { phone, deliver, send, run, server } = await withVerifiedPhone();
    const fresh = reinstalled(phone);
    publishPhone(server, CAROL, fresh);
    assert.match(deliver(fresh, "new phone"), NOT_TRUSTED);
    await run(verb === "paste" ? `verify ${fpOf(fresh)}` : `${verb} ${phone.deviceId}`, /is now (verified|approved)/);
    assert.equal(readBy(fresh, CAROL, await send("welcome back")).body, "welcome back");
    assert.equal(deliver(fresh, "thanks"), "thanks");
  }
});

test("the newest key's session is kept, however many the device had, so approving that key takes effect", async () => {
  const { phone, deliver, send, run, t1 } = await withVerifiedPhone();
  for (let i = 0; i < MAX_REPLACED_SESSIONS + 1; i++) {
    phone.deleteSession("oldmemo", T1, t1.deviceId);
    assert.equal(deliver(phone, `m${i}`), `m${i}`);
  }
  const fresh = reinstalled(phone);
  assert.match(deliver(fresh, "new phone"), NOT_TRUSTED);
  await run(`verify ${phone.deviceId}`, /is now verified/);
  assert.equal(readBy(fresh, CAROL, await send("welcome back")).body, "welcome back");
});

test("distrusting a device's changed key doesn't bring back a key that was only trusted automatically", async () => {
  const { phone, deliver, run, conv, accounts } = await withCarol();
  deliver(phone, "hello");
  deliver(reinstalled(phone), "new phone");
  await run(`distrust ${phone.deviceId}`, /is now distrusted/);
  const sent = messagesOf(accounts[T1]).length;
  conv.dispatchMessage("for carol");
  await until(() => errors(conv).length === 1, "the refusal");
  assert.match(errors(conv)[0], /none of carol@example\.org's devices are trusted yet/);
  assert.equal(messagesOf(accounts[T1]).length, sent);
});

test("a device verified before its first message: another key's message doesn't take its place", async () => {
  const { phone, deliver, send, run } = await withCarol();
  await run(`verify ${fpOf(phone)}`, /None of|is now verified/);
  await run("status", /carol@example\.org's devices/);
  await run(`verify ${fpOf(phone)}`, /is now verified/);
  const other = reinstalled(phone);
  assert.match(deliver(other, "it's me"), NOT_TRUSTED);
  const xml = await send("for carol");
  assert.equal(readBy(phone, CAROL, xml).body, "for carol");
  assert.throws(() => readBy(other, CAROL, xml));
});

test("/omemo says which key messages still go to while a new one waits", async () => {
  const { phone, deliver, run, conv } = await withVerifiedPhone();
  const other = reinstalled(phone);
  deliver(other, "it's me");
  await run("status", /carol@example\.org's devices/);
  const line = lastSaid(conv).split("\n").find((l) => l.includes(`device ${phone.deviceId}`));
  assert.ok(line.includes(fpOf(other)) && line.includes(fpOf(phone)), line);
  assert.match(line, /messages still go to/);
});

test("decryptMessage: a session whose key isn't accepted is kept beside the current one, and saved", () => {
  const ALICE = "alice@example.org";
  const alice = createStore();
  const bob = createStore();
  const other = reinstalled(alice);
  const from = (store, body) => encryptMessage(store, "twomemo", {
    ourJid: ALICE, body, recipients: [{ jid: CAROL, deviceId: bob.deviceId, bundle: bundleOf("twomemo", bob) }],
  }).encrypted;
  const read = (message, acceptKey) => decryptMessage(bob, message, { ourJid: CAROL, sender: ALICE, acceptKey });
  const keyOf = (store) => Buffer.from(store.session("twomemo", ALICE, alice.deviceId).peerIdentityKey).toString("hex");
  const asked = [];
  const refuse = (key) => {
    asked.push(Buffer.from(key).toString("hex"));
    return false;
  };

  assert.equal(read(from(alice, "one"), refuse).body, "one");
  assert.deepEqual(asked, [], "there's nothing to replace yet");
  const alicesKey = keyOf(bob);
  assert.equal(read(from(other, "two"), refuse).body, "two");
  assert.equal(asked.length, 1);
  assert.notEqual(asked[0], alicesKey);
  assert.equal(keyOf(bob), alicesKey);
  const loaded = OmemoStore.fromJSON(JSON.parse(JSON.stringify(bob.toJSON())));
  assert.equal(loaded.sessions("twomemo", ALICE, alice.deviceId).length, 2);

  // The same session again: still the other key's, still not current.
  assert.equal(read(from(other, "three"), refuse).body, "three");
  assert.equal(keyOf(bob), alicesKey);
  assert.equal(bob.sessions("twomemo", ALICE, alice.deviceId).length, 2);
  // Accepted: now it's the one we answer on.
  assert.equal(read(from(other, "four"), () => true).body, "four");
  assert.notEqual(keyOf(bob), alicesKey);
});

// --- verifying by number ---

test("/omemo verify and trust by number apply to the fingerprint that was shown, not to one that came later", async () => {
  for (const verb of ["verify", "trust"]) {
    const { phone, deliver, run, conv, t1 } = await withCarol();
    deliver(phone, "hello");
    await run("status", /carol@example\.org's devices/);
    const other = reinstalled(phone);
    deliver(other, "it's me");
    const before = t1.trustOf(CAROL, fpOf(other));
    await run(`${verb} ${phone.deviceId}`, /has changed since/);
    assert.ok(lastSaid(conv).includes(fpOf(other)), "the key it has now is shown");
    assert.equal(t1.trustOf(CAROL, fpOf(other)), before);
    // Now that one was shown.
    await run(`${verb} ${phone.deviceId}`, /is now (verified|approved)/);
    assert.equal(t1.trustOf(CAROL, fpOf(other)), verb === "verify" ? "verified" : "trusted");
  }
});

test("/omemo verify by number works when no fingerprint was shown yet, or the shown one is still right", async () => {
  const { phone, deliver, run, t1 } = await withCarol();
  deliver(phone, "hello");
  await run(`trust ${phone.deviceId}`, /is now approved/);
  await run("status", /carol@example\.org's devices/);
  await run(`verify ${phone.deviceId}`, /is now verified/);
  assert.equal(t1.trustOf(CAROL, fpOf(phone)), "verified");
  await tick();
});
