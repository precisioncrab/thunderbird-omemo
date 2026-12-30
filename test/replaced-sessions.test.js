/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Sessions a newer one replaced are kept for a while and still read, so two
 * devices that each start a session at the same moment end up on one of
 * them, and messages already under way on the old one aren't lost.
 */

import test from "node:test";
import assert from "node:assert/strict";
import * as keys from "../src/crypto/keys.js";
import { createStore, OmemoStore, MAX_REPLACED_SESSIONS } from "../src/omemo/store.js";
import * as f from "../src/omemo/formats.js";
import { parseXml, serialize } from "../src/omemo/xml.js";
import { encryptMessage, decryptMessage } from "../src/omemo/messages.js";
import { T1, T2, setup, until, bodies, bundleOf, reinstalled } from "./two-accounts.js";

const ALICE = "alice@example.org";
const BOB = "bob@example.org";
const reload = (store) => OmemoStore.fromJSON(JSON.parse(JSON.stringify(store.toJSON())));

function send(ns, from, body, to) {
  const { encrypted } = encryptMessage(from.store, ns, {
    ourJid: from.jid, body, recipients: [{ jid: to.jid, deviceId: to.store.deviceId, bundle: bundleOf(ns, to.store) }],
  });
  return serialize(f.buildEncrypted(ns, encrypted));
}
const receive = (to, xml, from) => decryptMessage(to.store, f.parseEncrypted(parseXml(xml)), { ourJid: to.jid, sender: from.jid });

for (const ns of keys.NAMESPACES) {
  test(`${ns}: both sides start at the same moment and go on reading each other`, () => {
    const alice = { jid: ALICE, store: createStore() };
    const bob = { jid: BOB, store: createStore() };
    // Both send before either receives, then the same with their automatic
    // empty answers, which cross as well.
    let toBob = send(ns, alice, "from alice", bob);
    let toAlice = send(ns, bob, "from bob", alice);
    const a1 = receive(alice, toAlice, bob);
    const b1 = receive(bob, toBob, alice);
    assert.deepEqual([a1.body, b1.body, a1.sessionStarted, b1.sessionStarted], ["from bob", "from alice", true, true]);
    toBob = send(ns, alice, null, bob);
    toAlice = send(ns, bob, null, alice);
    assert.equal(receive(alice, toAlice, bob).body, null);
    assert.equal(receive(bob, toBob, alice).body, null);

    // From here on they write in turn, and once more at the same moment.
    for (let i = 0; i < 3; i++) {
      alice.store = reload(alice.store);
      bob.store = reload(bob.store);
      assert.equal(receive(bob, send(ns, alice, `a${i}`, bob), alice).body, `a${i}`);
      assert.equal(receive(alice, send(ns, bob, `b${i}`, alice), bob).body, `b${i}`);
    }
    toBob = send(ns, alice, "crossing a", bob);
    toAlice = send(ns, bob, "crossing b", alice);
    assert.equal(receive(bob, toBob, alice).body, "crossing a");
    assert.equal(receive(alice, toAlice, bob).body, "crossing b");
    // Neither side needed another key exchange.
    assert.doesNotMatch(send(ns, alice, "last", bob), /prekey=|kex=/);
  });

  test(`${ns}: a second message sent before the other side's start arrived is read too`, () => {
    const alice = { jid: ALICE, store: createStore() };
    const bob = { jid: BOB, store: createStore() };
    const toBob = [send(ns, alice, "a1", bob), send(ns, alice, "a2", bob)];
    const toAlice = [send(ns, bob, "b1", alice), send(ns, bob, "b2", alice)];
    const read = (to, xmls, from) => xmls.map((xml) => receive(to, xml, from).body);
    assert.deepEqual(read(alice, [toAlice[0]], bob), ["b1"]);
    assert.deepEqual(read(bob, toBob, alice), ["a1", "a2"]);
    assert.deepEqual(read(alice, [toAlice[1]], bob), ["b2"]);
  });

  test(`${ns}: a message still under way on a replaced session is read, and answers go back on that session`, () => {
    const alice = { jid: ALICE, store: createStore() };
    const bob = { jid: BOB, store: createStore() };
    receive(bob, send(ns, alice, "one", bob), alice);
    receive(alice, send(ns, bob, null, alice), bob);
    const late = send(ns, alice, "late", bob);
    const first = bob.store.session(ns, ALICE, alice.store.deviceId);
    // The same device number starts over with new keys.
    const again = { jid: ALICE, store: reinstalled(alice.store) };
    const restarted = receive(bob, send(ns, again, "new start", bob), again);
    assert.equal(restarted.sessionStarted, true);
    bob.store = reload(bob.store);

    const r = receive(bob, late, alice);
    assert.deepEqual([r.body, r.sessionStarted, r.preKeyUsed], ["late", false, null]);
    assert.deepEqual(r.peerIdentityKey, first.peerIdentityKey, "with the identity key of that session, for the trust check");
    assert.deepEqual(bob.store.session(ns, ALICE, alice.store.deviceId).peerIdentityKey, first.peerIdentityKey);
    assert.equal(bob.store.sessions(ns, ALICE, alice.store.deviceId).length, 2, "the other one is kept in turn");
  });

  test(`${ns}: only the last few replaced sessions are kept`, () => {
    const bob = { jid: BOB, store: createStore() };
    const device = createStore();
    const installs = [];
    for (let i = 0; i < MAX_REPLACED_SESSIONS + 2; i++) {
      const alice = { jid: ALICE, store: reinstalled(device) };
      receive(bob, send(ns, alice, `start ${i}`, bob), alice);
      receive(alice, send(ns, bob, null, alice), bob);
      installs.push({ alice, later: send(ns, alice, `later ${i}`, bob) });
    }
    assert.equal(bob.store.sessions(ns, ALICE, device.deviceId).length, MAX_REPLACED_SESSIONS + 1);
    const before = JSON.stringify(bob.store.toJSON());
    assert.throws(() => receive(bob, installs[0].later, installs[0].alice), (e) => e.code === "decryption-failed");
    assert.equal(JSON.stringify(bob.store.toJSON()), before, "a message no session reads changes nothing");
    assert.equal(receive(bob, installs[1].later, installs[1].alice).body, "later 1", "the oldest one kept");
    assert.equal(bob.store.sessions(ns, ALICE, device.deviceId).length, MAX_REPLACED_SESSIONS + 1);
  });
}

test("replaced sessions are saved, checked on loading and deleted with the session; older key stores load", () => {
  const ns = "twomemo";
  const bob = { jid: BOB, store: createStore() };
  const first = { jid: ALICE, store: createStore() };
  const second = { jid: ALICE, store: reinstalled(first.store) };
  receive(bob, send(ns, first, "one", bob), first);
  receive(bob, send(ns, second, "two", bob), second);
  const id = first.store.deviceId;
  const saved = bob.store.toJSON();
  assert.equal(JSON.stringify(reload(bob.store).toJSON()), JSON.stringify(saved));
  assert.equal(reload(bob.store).sessions(ns, ALICE, id).length, 2);

  const changed = (change) => {
    const data = JSON.parse(JSON.stringify(saved));
    change(data.sessions[0]);
    return data;
  };
  assert.equal(OmemoStore.fromJSON(changed((s) => { delete s.replaced; })).sessions(ns, ALICE, id).length, 1);
  assert.throws(() => OmemoStore.fromJSON(changed((s) => { s.replaced = {}; })), /invalid/);
  assert.throws(() => OmemoStore.fromJSON(changed((s) => { s.replaced[0].peerIdentityKey = "AAAA"; })), /invalid/);
  assert.throws(() => OmemoStore.fromJSON(changed((s) => { s.replaced = Array(MAX_REPLACED_SESSIONS + 1).fill(s.replaced[0]); })), /invalid/);

  bob.store.deleteSession(ns, ALICE, id);
  assert.deepEqual(bob.store.sessions(ns, ALICE, id), []);
});

test("two Thunderbirds whose first messages cross keep reading each other", async () => {
  const { tb, accounts, lines } = await setup();
  const conv1 = tb.makeConversation(accounts[T1], T2);
  const conv2 = tb.makeConversation(accounts[T2], T1);
  conv1.dispatchMessage("hi from 1");
  conv2.dispatchMessage("hi from 2");
  await until(() => accounts[T1].received.length === 1 && accounts[T2].received.length === 1, "the first messages");
  const firstSent = (jid) => accounts[jid].sent.find((x) => x.startsWith("<message"));
  assert.match(firstSent(T1), /kex="true"/);
  assert.match(firstSent(T2), /kex="true"/, "both really started a session");
  await until(() => lines.filter((l) => /^sent an empty/.test(l)).length === 2, "both automatic answers");
  for (let i = 1; i <= 3; i++) {
    conv1.dispatchMessage(`1 says ${i}`);
    await until(() => accounts[T2].received.length === 1 + i, "test2's copy");
    conv2.dispatchMessage(`2 says ${i}`);
    await until(() => accounts[T1].received.length === 1 + i, "test1's copy");
  }
  assert.deepEqual(bodies(accounts[T2]), ["hi from 1", "1 says 1", "1 says 2", "1 says 3"]);
  assert.deepEqual(bodies(accounts[T1]), ["hi from 2", "2 says 1", "2 says 2", "2 says 3"]);
});
