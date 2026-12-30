/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Shared setup for tests that run the bridge with a few connected accounts
 * over the fake Thunderbird and the fake pubsub server.
 */

import assert from "node:assert/strict";
import { installBridge, FALLBACK_BODY } from "../src/omemo/bridge.js";
import { parseXml, serialize } from "../src/omemo/xml.js";
import { createStore, OmemoStore } from "../src/omemo/store.js";
import { encryptMessage, decryptMessage } from "../src/omemo/messages.js";
import * as f from "../src/omemo/formats.js";
import { createFakePepServer } from "./fake-pep.js";
import { createFakeThunderbird, parseToXmlNode } from "./fake-thunderbird.js";

export const T1 = "test1@example.org";
export const T2 = "test2@example.org";
export const CAROL = "carol@example.org";
export const STATES = { NOT_SUPPORTED: 0, AVAILABLE: 1, ENABLED: 2, TRUSTED: 3 };

export const tick = (ms = 5) => new Promise((r) => setTimeout(r, ms));

export async function until(check, what) {
  for (let i = 0; i < 400; i++) {
    if (check()) {
      return;
    }
    await tick();
  }
  assert.fail(`timed out waiting for ${what}`);
}

export function memoryFile() {
  let text = null;
  return { read: async () => text, write: async (t) => { text = t; } };
}

/** Connected accounts with OMEMO ready. `bridgeOptions` go to installBridge. */
export async function setup({ jids = [T1, T2], mode = "available", ...bridgeOptions } = {}) {
  const server = createFakePepServer();
  const tb = createFakeThunderbird(server);
  const lines = [];
  const files = new Map(); // one per account, kept across reconnects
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
    mode,
    encryptionStates: STATES,
    ...bridgeOptions,
  });
  const accounts = {};
  for (const jid of jids) {
    accounts[jid] = tb.makeAccount(jid);
    accounts[jid].onConnection();
  }
  const ready = (jid) => lines.filter((l) => l.startsWith(`OMEMO ready for ${jid}`)).length;
  await until(() => jids.every((j) => ready(j) === 1), "OMEMO to start");
  const storeOf = (jid) => bridge.accounts.get(accounts[jid]).store;
  /** Disconnects and connects an account, and waits until OMEMO is ready again. */
  async function reconnect(jid) {
    const before = ready(jid);
    accounts[jid]._disconnect();
    await tick(10);
    accounts[jid].onConnection();
    await until(() => ready(jid) > before, "OMEMO to start again");
  }
  return { server, tb, lines, bridge, accounts, files, storeOf, reconnect };
}

export const bodies = (account) => account.received.map((r) => r.body);
export const errors = (conv) => conv.shown.filter((m) => m.flags.error).map((m) => m.text);
export const said = (conv) => conv.shown.filter((m) => m.flags.system).map((m) => m.text);
export const lastSaid = (conv) => said(conv).at(-1) ?? "";
/** What Thunderbird's own send got, so went out unencrypted. */
export const plainSends = (tb) => tb.calls.filter((c) => c[0] === "dispatchMessage").map((c) => c[2]);

/** A fingerprint as fingerprint.js formats it, from a store's identity key. */
export const fpOf = (store) => Array.from(store.identityKeyPair().publicKey.curve25519, (b) => b.toString(16).padStart(2, "0")).join("").match(/.{8}/g).join(" ");

/** A device's bundle, as a contact would fetch it. */
export const bundleOf = (ns, store) => f.parseBundle(ns, parseXml(serialize(f.buildBundle(ns, store.bundle(ns)))));

/** A fresh install that got the same device number as `store`. */
export function reinstalled(store) {
  return OmemoStore.fromJSON({ ...createStore().toJSON(), deviceId: store.deviceId });
}

/** The messages an account sent, as text; emptyOnes: those without a payload. */
export const messagesOf = (account) => account.sent.filter((x) => x.startsWith("<message"));
export const emptyOnes = (account) => messagesOf(account).filter((x) => !x.includes("<payload"));

/** Publishes a phone (older OMEMO) as `jid`'s only device, or beside `others`. */
export function publishPhone(server, jid, phone, others = []) {
  server.put(jid, f.deviceListLocation("oldmemo").node, "current", f.buildDeviceList("oldmemo", [...others, { id: phone.deviceId }]));
  server.put(jid, f.bundleLocation("oldmemo", phone.deviceId).node, "current", f.buildBundle("oldmemo", phone.bundle("oldmemo")));
}

/** What `jid`'s `phone` reads in a stanza test1 sent; throws if it can't. */
export function readBy(phone, jid, xml) {
  const element = parseXml(xml).children.find((c) => c.name === "encrypted" && c.ns === f.NS.oldmemo);
  return decryptMessage(phone, f.parseEncrypted(element), { ourJid: jid, sender: `${T1}/Thunderbird` });
}

/** The <encrypted> element, as text, of one message from `from`'s device to `to`'s. */
export function encryptedXml(ns, from, { jid, body }, to) {
  const { encrypted } = encryptMessage(from, ns, {
    ourJid: jid,
    body,
    recipients: [{ jid: to.jid, deviceId: to.store.deviceId, bundle: bundleOf(ns, to.store) }],
  });
  return serialize(f.buildEncrypted(ns, encrypted));
}

/** A chat message stanza, as Thunderbird's parser gives it. `content` is XML. */
export function chatStanza(from, to, content) {
  return parseToXmlNode(`<message xmlns="jabber:client" from="${from}" to="${to}" type="chat">${content}</message>`);
}

export const withFallback = (encrypted) => `<body>${FALLBACK_BODY}</body>${encrypted}`;

/**
 * A Message Carbon (XEP-0280).
 *
 * @param {"sent"|"received"} kind
 * @param {{ outer: string|null, to: string, inner: string, content: string }} parts
 *   outer: the carbon's own sender (null: none); to: the account it's for;
 *   inner: the forwarded message's address attributes.
 */
export function carbonStanza(kind, { outer, to, inner, content }) {
  return parseToXmlNode(`<message xmlns="jabber:client"${outer ? ` from="${outer}"` : ""} to="${to}/Thunderbird">` +
    `<${kind} xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0"><message xmlns="jabber:client" ${inner} type="chat">` +
    `${content}</message></forwarded></${kind}></message>`);
}
