/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Message Carbons (XEP-0280): copies of our other devices' messages are taken
 * only from our own account, and only when they are our own messages: one we
 * sent, or one sent to us. The rest never reaches Thunderbird.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { createStore } from "../src/omemo/store.js";
import { T1, T2, CAROL, setup, bodies, encryptedXml, carbonStanza, withFallback } from "./two-accounts.js";

const PLAIN = "<body>plain text</body>";

test("a carbon without OMEMO is taken from our own account only", async () => {
  const { tb, accounts, lines } = await setup();
  const conv = tb.makeConversation(accounts[T2], T1);
  for (const [kind, inner] of [["sent", `from="${T2}/phone" to="${T1}"`], ["received", `from="${T1}/phone" to="${T2}"`]]) {
    accounts[T2].onMessageStanza(carbonStanza(kind, { outer: `${CAROL}/laptop`, to: T2, inner, content: PLAIN }));
    assert.deepEqual([accounts[T2].received.length, conv.shown.length], [0, 0], `${kind}: not shown`);
    assert.ok(lines.includes(`dropped a forged carbon: it came from ${CAROL}, not from ${T2}`), `${kind}: logged`);
  }
  // From our own account, with its address or without one.
  accounts[T2].onMessageStanza(carbonStanza("sent", { outer: T2, to: T2, inner: `from="${T2}/phone" to="${T1}"`, content: PLAIN }));
  accounts[T2].onMessageStanza(carbonStanza("received", { outer: null, to: T2, inner: `from="${T1}/phone" to="${T2}/phone"`, content: PLAIN }));
  assert.deepEqual(conv.shown.map((m) => [m.text, Boolean(m.flags.outgoing)]), [["plain text", true], ["plain text", false]]);
});

test("the sender of a carbon is checked before OMEMO is ready, and before anything else reads it", async () => {
  const { tb, bridge } = await setup();
  const early = tb.makeAccount("early@example.org"); // not connected: no key store yet
  const seen = [];
  bridge.watchStanzas({ message: ["urn:example:watched"] }, (account, stanza) => seen.push(stanza));
  const inner = `from="${T1}/phone" to="early@example.org"`;
  for (const content of [PLAIN, `<x xmlns="urn:example:watched"/>`]) {
    early.onMessageStanza(carbonStanza("received", { outer: CAROL, to: "early@example.org", inner, content }));
  }
  assert.deepEqual([early.received.length, seen.length], [0, 0]);
  early.onMessageStanza(carbonStanza("received", { outer: "early@example.org", to: "early@example.org", inner, content: `<x xmlns="urn:example:watched"/>` }));
  assert.equal(seen.length, 1, "our own account's carbons still reach a watch");
});

test("a carbon is also ours when it carries the address the server gave this connection", async () => {
  const { accounts } = await setup();
  accounts[T2]._connection._jid.jid = "test2@alias.example.org/Thunderbird";
  accounts[T2].onMessageStanza(carbonStanza("sent", { outer: "test2@alias.example.org", to: T2, inner: `from="test2@alias.example.org/phone" to="${T1}"`, content: PLAIN }));
  assert.deepEqual(bodies(accounts[T2]), ["plain text"]);
});

test("a 'sent' carbon counts only when we are the sender of the message in it", async () => {
  const { tb, accounts, storeOf } = await setup();
  const conv = tb.makeConversation(accounts[T2], T1);
  const t2 = { jid: T2, store: storeOf(T2) };
  const carol = createStore();
  for (const ns of ["oldmemo", "twomemo"]) {
    const content = withFallback(encryptedXml(ns, carol, { jid: CAROL, body: "from carol" }, t2));
    const before = JSON.stringify(t2.store.toJSON());
    accounts[T2].onMessageStanza(carbonStanza("sent", { outer: T2, to: T2, inner: `from="${CAROL}/laptop" to="${T1}"`, content }));
    assert.deepEqual([accounts[T2].received.length, conv.shown.length], [0, 0], `${ns}: not shown as ours`);
    assert.equal(JSON.stringify(t2.store.toJSON()), before, `${ns}: keys, sessions and trust are untouched`);
  }
  accounts[T2].onMessageStanza(carbonStanza("sent", { outer: T2, to: T2, inner: `from="${CAROL}/laptop" to="${T1}"`, content: PLAIN }));
  assert.equal(conv.shown.length, 0);
  // Without a sender it's our own account's (RFC 6120 8.1.2.1).
  accounts[T2].onMessageStanza(carbonStanza("sent", { outer: T2, to: T2, inner: `to="${T1}"`, content: PLAIN }));
  assert.deepEqual(conv.shown.map((m) => m.text), ["plain text"]);
});

test("a 'received' carbon counts only when the message in it was sent to us", async () => {
  const { tb, accounts, storeOf } = await setup();
  const conv = tb.makeConversation(accounts[T2], T1);
  const phone = createStore();
  const content = () => withFallback(encryptedXml("oldmemo", phone, { jid: T1, body: "for test2" }, { jid: T2, store: storeOf(T2) }));
  accounts[T2].onMessageStanza(carbonStanza("received", { outer: T2, to: T2, inner: `from="${T1}/phone" to="${CAROL}"`, content: content() }));
  assert.deepEqual([accounts[T2].received.length, conv.shown.length], [0, 0]);
  accounts[T2].onMessageStanza(carbonStanza("received", { outer: T2, to: T2, inner: `from="${T1}/phone" to="${T2}"`, content: content() }));
  assert.deepEqual(conv.shown.map((m) => [m.text, m.flags.isEncrypted]), [["for test2", true]]);
});
