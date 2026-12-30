/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * The hooks into Thunderbird's XMPP code, and each account's OMEMO
 * lifecycle (docs/TASKS.md 3.5-3.9 wiring). Everything from Thunderbird is
 * passed in, so tests run this against fake prototypes that behave like
 * comm-central's; the Experiment only loads the modules and calls
 * installBridge.
 *
 * Patched, on the shared prototypes (so every account and connection gets
 * them):
 *   XMPPConversationPrototype.dispatchMessage  encrypt 1:1 messages (milestone 4)
 *   XMPPAccountPrototype.onConnection          start OMEMO for the account
 *   XMPPAccountPrototype._disconnect           save the key store
 *   XMPPAccountPrototype.sendStanza            add our caps hash to presence
 *   XMPPAccountPrototype.onIQStanza            answer disco#info for our caps node
 *   XMPPAccountPrototype.onMessageStanza       decrypt; OMEMO device list pushes
 * plus OMEMO's +notify features in Thunderbird's SupportedFeatures, which
 * its disco#info reply lists. A hook's own failure is logged and never
 * stops Thunderbird's original code from running.
 *
 * Two generic hooks let other code (an add-on built on this one, such as
 * calling) share the patched functions instead of patching them again:
 * watchStanzas routes IQs and messages in chosen namespaces to a handler,
 * and addFeatures adds to our disco#info.
 *
 * Which conversations are encrypted (docs/TASKS.md 4.1) follows the user's
 * mode, set on the add-on's options page:
 *   "manual"     only chats the user switched on (the default)
 *   "available"  every contact who publishes OMEMO devices
 *   "always"     every contact; a contact without OMEMO can't be messaged
 *                until the user switches that chat off
 * and a per-contact choice ("on"/"off", kept in the key store) that
 * overrides the mode: Thunderbird's encryption button switches a chat on,
 * and the /omemo command switches it on, off or back to the mode. Incoming
 * OMEMO is decrypted in every mode. `encryptionAllowlist` (tests, and the
 * first test builds) forces encryption between two listed accounts; with no
 * mode set, only that list applies. In an encrypted conversation a message
 * that can't be encrypted is not sent at all, never sent in plaintext. The
 * same goes when it can't be told whether a chat is encrypted: a message
 * sent while the account's OMEMO is starting waits for it, and in mode
 * "available" a failed device lookup blocks the message (retryable) rather
 * than counting as "no OMEMO". An address with no PEP at all, such as a
 * JMP.chat or Cheogram phone number, counts as "no OMEMO" (pep.js fetchItems).
 * Encrypted messages that arrive before the account's keys are loaded wait
 * for them, and so do the ones after them.
 * A contact who used OMEMO with us before doesn't go back to "no OMEMO" on
 * their own: if their server lists no devices, messages are held back until
 * it does, or until the user switches that chat off.
 *
 * Thunderbird's chat UI shows a conversation's encryptionState (the lock
 * button and "Encryption Status"), which the bridge provides for XMPP 1:1
 * conversations, and a padlock on messages flagged isEncrypted: our local
 * echo, and whatever Thunderbird writes while handling a message we
 * decrypted.
 */

import { capsVer, CAPS_NODE, NOTIFY_FEATURES, NS_CAPS } from "./caps.js";
import { createOmemoAccount } from "./account.js";
import { NS_PUBSUB_EVENT, parseEvent } from "./pep.js";
import { NS, buildEncrypted, parseEncrypted, namespaceOf, findOurKey } from "./formats.js";
import { createSendIq, fromXmlNode, toXmlNode } from "./xmlnode.js";
import { encryptMessage, decryptMessage, OmemoError } from "./messages.js";
import { formatFingerprint, fingerprintOfWireKey, verificationUri } from "./fingerprint.js";
import { acceptsKey, decideTrust, isChosen, isUsable, noticeText, TRUST_DESCRIPTIONS } from "./trust.js";

const NS_DISCO_INFO = "http://jabber.org/protocol/disco#info";
const DEVICE_LIST_NODES = new Set([`${NS.oldmemo}.devicelist`, `${NS.twomemo}:devices`]);
const NS_CARBONS = "urn:xmpp:carbons:2";
const NS_HINTS = "urn:xmpp:hints";
const NS_EME = "urn:xmpp:eme:0";

/** How often each account's upkeep runs while connected (signed prekey rotation). */
const MAINTAIN_EVERY_MS = 6 * 60 * 60 * 1000;

/**
 * A device that hasn't sent a message for this long (or, if it never has,
 * has been listed this long) is left out when encrypting, unless that would
 * leave none of its owner's devices (milestone 6). Old app installs stay on
 * device lists forever otherwise.
 */
export const STALE_AFTER_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * When messages from a device can't be read any more, we start a new session
 * with it, but not for every message, since anyone can send one that looks
 * like that: again only after this long, and twice as long each further
 * time, up to a day.
 */
export const REPAIR_WAIT_MS = 10 * 60 * 1000;
const REPAIR_WAIT_MAX_MS = 24 * 60 * 60 * 1000;

/**
 * How many of those new sessions per account and REPAIR_WAIT_MS may be with
 * devices that never used OMEMO with us before.
 */
export const MAX_REPAIRS_UNKNOWN = 10;

/**
 * How often we look at the published keys of a device whose session has a
 * key we don't encrypt to, in case it's the one we trust.
 */
const KEY_LOOKUP_WAIT_MS = 10 * 60 * 1000;

/** The <body> other clients show when they can't decrypt. */
export const FALLBACK_BODY = "This message is OMEMO encrypted, and your client can't decrypt it.";

/** What the user sees when a message for them couldn't be decrypted (docs/TASKS.md 4.9). */
const DECRYPT_NOTICES = {
  "not-for-this-device": "[OMEMO] This message wasn't encrypted for this device.",
  "no-session": "[OMEMO] This message couldn't be decrypted: there's no session with the sender's device yet.",
  "unknown-signed-prekey": "[OMEMO] This message couldn't be decrypted: it uses keys this device no longer has.",
  "unknown-pre-key": "[OMEMO] This message couldn't be decrypted: it uses a one-time key that's already used.",
  "decryption-failed": "[OMEMO] This message couldn't be decrypted (damaged, repeated or out of sync).",
  "bad-payload": "[OMEMO] This message's text couldn't be decrypted.",
  "sender-mismatch": "[OMEMO] This message claims to be from someone else and was not shown.",
};

/**
 * @param {object} tb - what Thunderbird provides.
 * @param {object} tb.xmppBase - xmpp-base.sys.mjs's exports.
 * @param {object} tb.Stanza - from xmpp-xml.sys.mjs.
 * @param {string[]} tb.SupportedFeatures - from xmpp-xml.sys.mjs (mutated).
 * @param {typeof setTimeout} tb.setTimer
 * @param {typeof clearTimeout} tb.clearTimer
 * @param {string} tb.appName - for our disco identity ("Thunderbird").
 * @param {(jid: string) => import("./persist.js").FileAccess} tb.fileAccessFor
 * @param {() => object[]} [tb.connectedAccounts] - XMPP accounts already
 *   connected when we install.
 * @param {(line: string) => void} tb.log
 * @param {(conversationId: number, text: string) => void} [tb.onOutgoing]
 * @param {(from: string, payload: { namespace: string, xml: string }) => void} [tb.onIncomingEncrypted]
 * @param {string[]} [tb.encryptionAllowlist] - bare JIDs; conversations
 *   between two of them are encrypted. Empty (the default): none are.
 * @param {"manual"|"available"|"always"} [tb.mode] - see above; change it
 *   later with updateSettings.
 * @param {boolean} [tb.optIn] - older name for mode "manual".
 * @param {(section: "verify"|"instructions") => void} [tb.onShowPage] -
 *   opens the add-on's page at its QR codes (/omemo qr) or instructions
 *   (/omemo help).
 * @param {() => number} [tb.now] - the clock, for "last message" times in
 *   /omemo status (tests).
 * @param {{ NOT_SUPPORTED: number, AVAILABLE: number, ENABLED: number, TRUSTED: number }} [tb.encryptionStates]
 *   - Ci.prplIConversation's ENCRYPTION_* values; without them the
 *   conversation encryption API isn't provided.
 * @returns {{ accounts: Map<object, object>, runCommand: (conversation: object, args: string) => boolean,
 *   updateSettings: (settings: { mode: string|null }) => void, saveAll: () => Promise<void>,
 *   uninstall: () => Promise<void> }}
 */
export function installBridge(tb) {
  const { xmppBase, Stanza, SupportedFeatures, setTimer, clearTimer, appName, fileAccessFor, log } = tb;
  const conv = xmppBase.XMPPConversationPrototype;
  const acct = xmppBase.XMPPAccountPrototype;
  const targets = [
    [conv, "dispatchMessage"],
    [acct, "onConnection"],
    [acct, "_disconnect"],
    [acct, "sendStanza"],
    [acct, "onIQStanza"],
    [acct, "onMessageStanza"],
  ];
  const missing = targets.filter(([proto, name]) => typeof proto?.[name] !== "function").map(([, name]) => name);
  if (missing.length) {
    throw new Error(`Can't hook Thunderbird's XMPP code: missing ${missing.join(", ")}.`);
  }

  const originals = new Map(targets.map(([proto, name]) => [name, proto[name]]));
  const allowlist = new Set((tb.encryptionAllowlist ?? []).map((j) => j.toLowerCase()));
  const MODES = ["manual", "available", "always"];
  let mode = tb.mode ?? (tb.optIn ? "manual" : null);
  if (mode !== null && !MODES.includes(mode)) {
    throw new Error(`Unknown encryption mode "${mode}".`);
  }
  // Contacts found to have no OMEMO devices, so an SMS contact isn't looked
  // up on every message: "<our jid> <their jid>" -> time to look again.
  const noDevicesUntil = new Map();
  const NO_DEVICES_RECHECK_MS = 10 * 60 * 1000;
  const states = tb.encryptionStates ?? null;
  const now = tb.now ?? Date.now;

  // Members we add to XMPPConversationPrototype itself (it inherits them
  // from Thunderbird's generic conversation), restored on uninstall.
  const ownPatches = [];
  function patchOwn(obj, name, descriptor) {
    ownPatches.push({ obj, name, previous: Object.getOwnPropertyDescriptor(obj, name) });
    Object.defineProperty(obj, name, descriptor.get
      ? { configurable: true, get: descriptor.get }
      : { configurable: true, writable: true, value: descriptor.value });
  }
  const addedFeatures = NOTIFY_FEATURES.filter((f) => !SupportedFeatures.includes(f));
  SupportedFeatures.push(...addedFeatures);

  /**
   * Features other code adds to our disco#info (addFeatures), for example
   * Jingle's for calls. Listed in the next presence's caps hash, so add them
   * before accounts connect where possible. Removed on uninstall.
   */
  function addFeatures(features) {
    const fresh = [...new Set(features)].filter((f) => typeof f === "string" && f && !SupportedFeatures.includes(f));
    SupportedFeatures.push(...fresh);
    addedFeatures.push(...fresh);
    if (fresh.length) {
      log(`disco features added: ${fresh.join(", ")}; caps ver ${ver()}`);
    }
    return () => {
      for (const f of fresh) {
        const i = SupportedFeatures.indexOf(f);
        if (i >= 0) {
          SupportedFeatures.splice(i, 1);
        }
        const j = addedFeatures.indexOf(f);
        if (j >= 0) {
          addedFeatures.splice(j, 1);
        }
      }
    };
  }

  /**
   * Stanzas other code handles instead of Thunderbird (watchStanzas), for
   * example Jingle IQs and call messages. A watch names namespaces: an IQ get
   * or set with a child element in one of `iq`, or a message with a child in
   * one of `message` (directly, or in the message a Message Carbon forwards),
   * goes to the watch's handler, and Thunderbird never sees it. The handler
   * answers IQs itself. The first matching watch wins.
   */
  const watches = new Set();
  function watchStanzas({ iq = [], message = [] } = {}, handler) {
    const watch = { iq: new Set(iq), message: new Set(message), handler };
    watches.add(watch);
    return () => watches.delete(watch);
  }
  const elementChildren = (node) => (node?.children ?? []).filter((c) => c.type !== "text");
  const isCarbon = (c) => c.uri === NS_CARBONS && (c.localName === "sent" || c.localName === "received");
  function watchFor(stanza, kind) {
    if (!watches.size) {
      return null;
    }
    let namespaces;
    if (kind === "iq") {
      if (!["get", "set"].includes(stanza.attributes.type)) {
        return null;
      }
      namespaces = elementChildren(stanza).map((c) => c.uri);
    } else {
      const carbon = elementChildren(stanza).find(isCarbon);
      const inner = carbon ? carbon.getElement(["forwarded", "message"]) : null;
      namespaces = [...elementChildren(stanza), ...elementChildren(inner)].map((c) => c.uri);
    }
    for (const watch of watches) {
      if (namespaces.some((ns) => watch[kind].has(ns))) {
        return watch;
      }
    }
    return null;
  }
  /** Hands a watched stanza to its handler; true when one took it. */
  function deliverWatched(account, stanza, kind) {
    const watch = watchFor(stanza, kind);
    if (!watch) {
      return false;
    }
    try {
      watch.handler(account, stanza, kind);
    } catch (e) {
      log(`ERROR: a ${kind} watch handler failed: ${e?.message ?? e}`);
    }
    return true;
  }

  /** @type {Map<object, ReturnType<typeof createOmemoAccount>>} */
  const accounts = new Map();
  // Settles when each account's start() has finished or failed; until then
  // the account is in `starting` too.
  const started = new Map();
  const starting = new Set();
  // Messages that came before an account's keys were loaded, in order:
  // account -> [stanza, ...other arguments][]. Kept across a disconnect.
  const held = new Map();
  // The save each account's last disconnect started, by JID: the next
  // connection loads the file after it.
  const lastSaves = new Map();
  // Saves still running for accounts that disconnected; uninstall and
  // saveAll wait for them.
  const pendingSaves = new Set();
  // Each account's upkeep timer (signed prekey rotation), while connected.
  const maintenanceTimers = new Map();

  function scheduleMaintenance(account, omemo) {
    const timer = setTimer(() => {
      if (accounts.get(account) !== omemo) {
        return;
      }
      omemo.maintain()
        .catch((e) => log(`ERROR: OMEMO upkeep for ${bareJidOf(account)} failed: ${e?.message ?? e}`))
        .finally(() => {
          if (accounts.get(account) === omemo) {
            scheduleMaintenance(account, omemo);
          }
        });
    }, MAINTAIN_EVERY_MS);
    timer?.unref?.(); // Node (tests): don't keep the process alive
    maintenanceTimers.set(account, timer);
  }

  const safely = (what, fn) => {
    try {
      return fn();
    } catch (e) {
      log(`ERROR: ${what} failed: ${e?.message ?? e}`);
      return undefined;
    }
  };
  const bareJidOf = (account) => {
    const jid = account._jid;
    return (jid?.node ? `${jid.node}@${jid.domain}` : jid?.domain ?? "").toLowerCase();
  };
  const identity = () => ({ category: "client", type: "pc", name: appName });
  // Accounts start one after another, with a pause between, so first-connect
  // key generation (hundreds of keys per account, synchronous) doesn't
  // freeze Thunderbird for all accounts at once.
  let startQueue = Promise.resolve();
  const pause = () => new Promise((resolve) => setTimer(resolve, 50));
  const ver = () => capsVer({ identities: [identity()], features: [...SupportedFeatures] });

  function startAccount(account) {
    const jid = bareJidOf(account);
    if (!jid || accounts.has(account)) {
      return;
    }
    const omemo = createOmemoAccount({
      jid,
      sendIq: createSendIq(account, { Stanza, setTimer, clearTimer }),
      fileAccess: fileAccessFor(jid),
      log,
      onSaving: (problem) => safely("telling about saving the keys", () => tellAccount(account, problem === null
        ? `The encryption keys for ${jid} are saved again.`
        : `Warning: the encryption keys for ${jid} couldn't be saved (${problem}). Encrypted chats go on, but if this lasts until Thunderbird closes, `
          + "messages may be unreadable afterwards. Check that the disk isn't full. The add-on keeps trying.")),
      onNewOwnDevice: (device) => safely("telling about a new device", () => announceOwnDevice(account, omemo, device)),
      saverOptions: { setTimer, clearTimer },
    });
    accounts.set(account, omemo);
    starting.add(account);
    const isCurrent = () => accounts.get(account) === omemo;
    // Loading the keys doesn't wait in the queue: messages may be coming in.
    const loaded = Promise.resolve(lastSaves.get(jid))
      .then(() => (isCurrent() ? omemo.load() : undefined))
      .then(() => {
        if (isCurrent() && omemo.store) {
          releaseHeld(account);
        }
      })
      .catch(() => {}); // start() fails with the same error
    startQueue = startQueue
      .then(pause)
      .then(() => loaded)
      .then(() => (isCurrent() ? omemo.start() : undefined))
      .then(() => {
        if (accounts.get(account) === omemo) {
          scheduleMaintenance(account, omemo);
        }
        notifyConversations(account);
      })
      .catch((e) => {
        log(`ERROR: starting OMEMO for ${jid} failed: ${e?.message ?? e}`);
      })
      .then(() => {
        if (isCurrent()) {
          starting.delete(account);
          releaseHeld(account);
        }
      });
    started.set(account, startQueue);
  }

  /**
   * Whether a message has to wait for the account's keys: it's encrypted
   * with OMEMO and they're being loaded or made. Later messages wait behind
   * it, so the order stays. Group chats aren't ours to decrypt.
   */
  function mustWait(account, stanza) {
    if (stanza.attributes.type === "groupchat") {
      return false;
    }
    if (held.has(account)) {
      return true;
    }
    if (!starting.has(account) || accounts.get(account)?.store) {
      return false;
    }
    const message = omemoMessageIn(account, stanza);
    return message !== null && decrypts(account, message.peerJid);
  }

  /** Handles the messages that waited for the account's keys. */
  function releaseHeld(account) {
    const messages = held.get(account) ?? [];
    held.delete(account);
    if (messages.length) {
      log(`handling ${messages.length} messages for ${bareJidOf(account)} that came before its keys were loaded`);
    }
    for (const [stanza, ...rest] of messages) {
      safely("handling a message that waited", () => receiveMessage(account, stanza, rest));
    }
  }

  function stopAccount(account) {
    const omemo = accounts.get(account);
    if (!omemo) {
      return Promise.resolve();
    }
    accounts.delete(account);
    started.delete(account);
    starting.delete(account);
    if (maintenanceTimers.has(account)) {
      clearTimer(maintenanceTimers.get(account));
      maintenanceTimers.delete(account);
    }
    const jid = bareJidOf(account);
    const saving = omemo.stop()
      .catch((e) => log(`ERROR: saving OMEMO keys for ${jid} failed: ${e?.message ?? e}`))
      .finally(() => {
        pendingSaves.delete(saving);
        if (lastSaves.get(jid) === saving) {
          lastSaves.delete(jid);
        }
      });
    pendingSaves.add(saving);
    lastSaves.set(jid, saving);
    return saving;
  }

  /**
   * Writes every account's pending key store changes now, and waits for the
   * saves of accounts that just disconnected (Thunderbird's shutdown).
   */
  async function saveAll() {
    const saves = [...accounts].map(([account, omemo]) =>
      omemo.save().catch((e) => log(`ERROR: saving OMEMO keys for ${bareJidOf(account)} failed: ${e?.message ?? e}`)));
    await Promise.all([...saves, ...pendingSaves]);
  }

  const bare = (jid) => {
    const s = String(jid ?? "");
    const slash = s.indexOf("/");
    return (slash < 0 ? s : s.slice(0, slash)).toLowerCase();
  };

  /**
   * Whether this account's conversation with peerJid is encrypted (4.1).
   *
   * @returns {"yes"|"no"|"if-devices"|"not-ready"} "if-devices": mode
   *   "available" and no choice for this contact, so it depends on whether
   *   they have OMEMO. "not-ready": the key store, which holds the
   *   per-contact choice, isn't loaded yet.
   */
  function wantsEncryption(account, peerJid) {
    const ourJid = bareJidOf(account);
    if (ourJid === peerJid) {
      return "no";
    }
    if (allowlist.has(ourJid) && allowlist.has(peerJid)) {
      return "yes";
    }
    if (mode === null) {
      return "no";
    }
    const store = accounts.get(account)?.store;
    if (!store) {
      return "not-ready";
    }
    const choice = store.encryptionChoice(peerJid);
    if (choice === "on") {
      return "yes";
    }
    if (choice === "off" || mode === "manual") {
      return "no";
    }
    return mode === "always" ? "yes" : "if-devices";
  }

  /** Whether to decrypt what this account receives in a conversation with peerJid. */
  function decrypts(account, peerJid) {
    const ourJid = bareJidOf(account);
    return mode !== null || (ourJid !== peerJid && allowlist.has(ourJid) && allowlist.has(peerJid));
  }

  /** Whether we already know this contact publishes OMEMO devices. */
  function knownToHaveDevices(account, peerJid) {
    const store = accounts.get(account)?.store;
    return Boolean(store && (store.devices("twomemo", peerJid).length || store.devices("oldmemo", peerJid).length));
  }

  /**
   * Whether the contact has OMEMO devices, fetching their lists if we don't
   * know. A contact whose lists both came back empty is remembered for a
   * while; a failed lookup is not remembered.
   *
   * @param {{ refresh?: boolean }} [options] - refresh: ask the server now,
   *   whatever we remember.
   * @returns {Promise<{ found: boolean|null, error: string|null }>} found:
   *   null if it couldn't be told (OMEMO not ready, or a lookup failed).
   */
  async function lookUpDevices(account, peerJid, { refresh = false } = {}) {
    if (!refresh && knownToHaveDevices(account, peerJid)) {
      return { found: true, error: null };
    }
    const key = `${bareJidOf(account)} ${peerJid}`;
    if (!refresh && (noDevicesUntil.get(key) ?? 0) > Date.now()) {
      return { found: false, error: null };
    }
    const omemo = accounts.get(account);
    if (!omemo?.store) {
      return { found: null, error: "OMEMO isn't ready for this account yet" };
    }
    let found;
    try {
      const lists = await Promise.all([omemo.getDevices("twomemo", peerJid, { refresh }), omemo.getDevices("oldmemo", peerJid, { refresh })]);
      found = lists.some((l) => l.length);
    } catch (e) {
      log(`looking up ${peerJid}'s OMEMO devices failed: ${e?.message ?? e}`);
      return { found: null, error: String(e?.message ?? e) };
    }
    if (found) {
      noDevicesUntil.delete(key);
    } else {
      noDevicesUntil.set(key, Date.now() + NO_DEVICES_RECHECK_MS);
    }
    return { found, error: null };
  }

  /**
   * Whether messages to this contact wait although we know no devices of
   * theirs: mode "available", no choice for the chat, and they used OMEMO
   * with us before.
   */
  function heldBackWithoutDevices(account, peerJid) {
    return wantsEncryption(account, peerJid) === "if-devices"
      && !knownToHaveDevices(account, peerJid)
      && accounts.get(account).store.hasUsedOmemo(peerJid);
  }

  /** Tells Thunderbird's UI to redraw a conversation's encryption state. */
  function notifyConversation(conversation) {
    safely("updating the encryption button", () => conversation.notifyObservers?.(conversation, "update-conv-encryption"));
  }

  function notifyConversations(account, peerJid = null) {
    for (const conversation of account._conv?.values?.() ?? []) {
      if (peerJid === null || bare(conversation.to) === peerJid) {
        notifyConversation(conversation);
      }
    }
  }

  /** Whether every device the contact lists has a verified key (the lock's "verified"). */
  function allVerified(account, peerJid) {
    const store = accounts.get(account).store;
    const ids = new Set([...store.devices("twomemo", peerJid), ...store.devices("oldmemo", peerJid)].map((d) => d.id));
    return ids.size > 0 && [...ids].every((id) => {
      const fp = store.deviceKey(peerJid, id);
      return fp !== null && store.trustOf(peerJid, fp) === "verified";
    });
  }

  /** The conversation's state for Thunderbird's encryption button. */
  function encryptionStateOf(conversation) {
    const account = conversation._account;
    if (!accounts.get(account)?.store) {
      return states.NOT_SUPPORTED;
    }
    const peerJid = bare(conversation.to);
    const wants = wantsEncryption(account, peerJid);
    const encrypted = states.ENABLED;
    if (wants === "yes") {
      return allVerified(account, peerJid) ? states.TRUSTED : encrypted;
    }
    if (knownToHaveDevices(account, peerJid)) {
      if (wants === "if-devices") {
        return allVerified(account, peerJid) ? states.TRUSTED : encrypted;
      }
      return mode === null ? states.NOT_SUPPORTED : states.AVAILABLE;
    }
    if (mode !== null && !conversation._omemoLookedUp) {
      // Look the contact's devices up once; redraw if they have some.
      conversation._omemoLookedUp = true;
      lookUpDevices(account, peerJid).then(({ found }) => {
        if (found === null) {
          conversation._omemoLookedUp = false; // try again next time
        } else if (found) {
          notifyConversation(conversation);
        }
      });
    }
    // Nothing goes out unencrypted there, so the lock doesn't say it does.
    return heldBackWithoutDevices(account, peerJid) ? encrypted : states.NOT_SUPPORTED;
  }

  /** When we last heard from a device, or (never) since it was first listed. */
  function lastSignOf(store, jid, deviceId) {
    const last = store.lastMessageFrom(jid, deviceId);
    if (last !== null) {
      return last;
    }
    const listed = ["twomemo", "oldmemo"].flatMap((ns) => store.devices(ns, jid)).filter((d) => d.id === deviceId);
    return listed.length ? Math.min(...listed.map((d) => d.firstSeen)) : now();
  }

  /**
   * Which of these devices of one JID to leave out as stale: silent past
   * STALE_AFTER_MS, unless that's all of them.
   *
   * @returns {Set<number>}
   */
  function staleAmong(store, jid, deviceIds) {
    const stale = new Set(deviceIds.filter((id) => now() - lastSignOf(store, jid, id) > STALE_AFTER_MS));
    return stale.size < new Set(deviceIds).size ? stale : new Set();
  }

  /** The fingerprint of the device's key in this session; null without one. */
  const keyOf = (ns, session) => (session ? fingerprintOfWireKey(ns, session.peerIdentityKey) : null);
  const usableKey = (store, jid, fingerprint) => fingerprint !== null && isUsable(store.trustOf(jid, fingerprint));
  const chosenKey = (store, jid, fingerprint) => fingerprint !== null && isChosen(store.trustOf(jid, fingerprint));

  // "<our jid> <ns> <jid> <device>" -> when to look at its published keys
  // again (KEY_LOOKUP_WAIT_MS).
  const nextKeyLookup = new Map();

  /**
   * The session we may send on: the current one, or if its key isn't one we
   * encrypt to, a replaced one whose key the user verified or approved,
   * which becomes the current one.
   *
   * @returns {object|null} null if there's none; the store is unchanged then.
   */
  function usableSession(store, ns, jid, deviceId) {
    const current = store.session(ns, jid, deviceId);
    if (usableKey(store, jid, keyOf(ns, current))) {
      return current;
    }
    const session = store.sessions(ns, jid, deviceId).find((s) => chosenKey(store, jid, keyOf(ns, s))) ?? null;
    if (session) {
      store.useSession(ns, jid, deviceId, session, session);
    }
    return session;
  }

  /**
   * Sets the user's trust in a device's key. If we have sessions with that
   * device under several keys, the one with a key the user just chose is
   * used from now on.
   */
  function setKeyTrust(store, ourJid, jid, deviceId, fingerprint, state) {
    store.setTrust(jid, fingerprint, state);
    for (const ns of ["twomemo", "oldmemo"]) {
      nextKeyLookup.delete(`${ourJid} ${ns} ${jid} ${deviceId}`);
      if (isUsable(state) && keyOf(ns, store.session(ns, jid, deviceId)) !== fingerprint) {
        const session = store.sessions(ns, jid, deviceId).find((s) => keyOf(ns, s) === fingerprint);
        if (session) {
          store.useSession(ns, jid, deviceId, session, session);
        }
      }
    }
  }

  /**
   * The devices to encrypt for, grouped by the namespace each gets: twomemo
   * if it's on that JID's twomemo device list, otherwise oldmemo (4.2, per
   * device). Conversations-based clients such as Cheogram only speak
   * oldmemo, while our Thunderbird devices are on both lists, so one message
   * can need both. Bundles are attached where there's no session yet, or
   * none with a key we encrypt to.
   */
  async function recipientsByNamespace(omemo, ourJid, peerJid) {
    const store = omemo.store;
    const ids = {};
    for (const ns of ["twomemo", "oldmemo"]) {
      ids[ns] = {
        [peerJid]: (await omemo.getDevices(ns, peerJid)).map((d) => d.id),
        [ourJid]: store.devices(ns, ourJid).map((d) => d.id).filter((id) => id !== store.deviceId),
      };
    }
    const byNs = { twomemo: [], oldmemo: [] };
    for (const jid of [peerJid, ourJid]) {
      for (const id of ids.twomemo[jid]) {
        byNs.twomemo.push({ jid, deviceId: id });
      }
      for (const id of ids.oldmemo[jid].filter((i) => !ids.twomemo[jid].includes(i))) {
        byNs.oldmemo.push({ jid, deviceId: id });
      }
    }
    for (const [ns, targets] of Object.entries(byNs)) {
      for (const t of targets) {
        if (usableSession(store, ns, t.jid, t.deviceId)) {
          continue;
        }
        if (store.session(ns, t.jid, t.deviceId)) {
          const key = `${ourJid} ${ns} ${t.jid} ${t.deviceId}`;
          if ((nextKeyLookup.get(key) ?? 0) > now()) {
            continue;
          }
          nextKeyLookup.set(key, now() + KEY_LOOKUP_WAIT_MS);
        }
        try {
          t.bundle = (await omemo.getBundle(ns, t.jid, t.deviceId)) ?? undefined;
        } catch (e) {
          log(`${ns}: no usable bundle for ${t.jid} device ${t.deviceId}: ${e?.message ?? e}`);
        }
      }
    }
    // Trust (milestone 5): leave out devices we don't encrypt to, and collect
    // what the user should hear about (new devices, changed keys).
    const notices = [];
    const heldBack = [];
    for (const [ns, targets] of Object.entries(byNs)) {
      byNs[ns] = targets.filter((t) => {
        if (usableSession(store, ns, t.jid, t.deviceId)) {
          return true; // the device's latest message may have come with another key; that one waits
        }
        const session = store.session(ns, t.jid, t.deviceId);
        const published = t.bundle ? formatFingerprint(t.bundle.identityKey.curve25519) : null;
        if (session && chosenKey(store, t.jid, published)) {
          t.fresh = true; // the published key is the one the user chose: a new session with it
          return true;
        }
        const fingerprint = keyOf(ns, session) ?? published;
        if (fingerprint === null) {
          return true; // no key to judge; encryptMessage reports it as unreachable
        }
        const decision = decideTrust(store, t.jid, t.deviceId, fingerprint);
        notices.push(...decision.notices);
        if (!decision.use) {
          heldBack.push(t);
        }
        return decision.use;
      });
    }
    // Milestone 6: leave out devices that have been silent for months.
    for (const jid of [peerJid, ourJid]) {
      const all = [...byNs.twomemo, ...byNs.oldmemo].filter((t) => t.jid === jid).map((t) => t.deviceId);
      const stale = staleAmong(store, jid, all);
      for (const id of stale) {
        log(`not encrypting to ${jid} device ${id}: no messages from it for over ${STALE_AFTER_MS / 86400000} days`);
      }
      for (const ns of ["twomemo", "oldmemo"]) {
        byNs[ns] = byNs[ns].filter((t) => t.jid !== jid || !stale.has(t.deviceId));
      }
    }
    return { byNs, notices, heldBack };
  }

  /**
   * Sends a message stanza with one <encrypted> per namespace; each client
   * reads the one it understands.
   *
   * @param {{ ns: string, encrypted: object }[]} parts
   */
  function sendEncryptedStanza(account, to, parts, withBody) {
    const children = [];
    if (withBody) {
      children.push(Stanza.node("body", null, null, FALLBACK_BODY));
    }
    for (const { ns, encrypted } of parts) {
      children.push(toXmlNode(buildEncrypted(ns, encrypted), Stanza));
    }
    children.push(Stanza.node("store", NS_HINTS));
    for (const { ns } of parts) {
      children.push(Stanza.node("encryption", NS_EME, { namespace: NS[ns], name: "OMEMO" }));
    }
    account.sendStanza(Stanza.node("message", null, { to, type: "chat" }, children));
  }

  /** Encrypts and sends one chat message; throws if it can't be encrypted. */
  async function sendEncrypted(conversation, text) {
    const account = conversation._account;
    const omemo = accounts.get(account);
    if (!omemo?.store) {
      throw new Error("OMEMO isn't ready for this account yet.");
    }
    const ourJid = bareJidOf(account);
    const peerJid = bare(conversation.to);
    const { byNs, notices, heldBack } = await recipientsByNamespace(omemo, ourJid, peerJid);
    for (const t of heldBack) {
      const state = omemo.store.trustOf(t.jid, omemo.store.deviceKey(t.jid, t.deviceId));
      log(`not encrypting to ${t.jid} device ${t.deviceId}: its key is ${state ?? "unknown"}`);
    }
    for (const line of [...keptNotices(omemo.store, ourJid, peerJid), ...notices.map(noticeText)]) {
      say(conversation, line);
    }
    if (![...byNs.twomemo, ...byNs.oldmemo].some((r) => r.jid === peerJid)) {
      if (heldBack.some((r) => r.jid === peerJid)) {
        throw new Error(`none of ${peerJid}'s devices are trusted yet (type /omemo to see them, then /omemo verify <device> or /omemo trust <device>).`);
      }
      throw new Error(`${peerJid} has no OMEMO devices${mode === "always" || mode === "available" ? " (type /omemo off to allow unencrypted messages with them)" : ""}.`);
    }
    const parts = [];
    for (const ns of ["twomemo", "oldmemo"]) {
      if (!byNs[ns].length) {
        continue;
      }
      const { encrypted, skipped } = encryptMessage(omemo.store, ns, { ourJid, body: text, recipients: byNs[ns] });
      for (const s of skipped) {
        log(`${ns}: couldn't encrypt for ${s.jid} device ${s.deviceId}: ${s.reason}`);
      }
      if (encrypted.keys.length) {
        parts.push({ ns, encrypted });
      }
    }
    const reachesPeer = parts.some(({ ns, encrypted }) =>
      encrypted.keys.some((k) => byNs[ns].some((r) => r.jid === peerJid && r.deviceId === k.rid)));
    if (!reachesPeer) {
      throw new Error(`couldn't encrypt for any of ${peerJid}'s devices.`);
    }
    sendEncryptedStanza(account, conversation.to, parts, true);
    log(`sent an encrypted message to ${peerJid} (${parts.map(({ ns, encrypted }) => `${ns}: ${encrypted.keys.length} device keys`).join(", ")})`);
    // Local echo, as Thunderbird's own _displaySentMsg does.
    const who = account._connection?._jid?.jid || account.name;
    conversation.writeMessage(who, text, {
      outgoing: true,
      isEncrypted: true,
      _alias: conversation.account?.alias || conversation.account?.statusInfo?.displayName,
    });
  }

  /** An empty OMEMO message to one device, confirming a session it started (4.10). */
  function sendEmptyMessage(account, ns, peerJid, deviceId) {
    const omemo = accounts.get(account);
    const { encrypted } = encryptMessage(omemo.store, ns, {
      ourJid: bareJidOf(account),
      body: null,
      recipients: [{ jid: peerJid, deviceId }],
    });
    if (encrypted.keys.length) {
      sendEncryptedStanza(account, peerJid, [{ ns, encrypted }], false);
      log(`sent an empty ${ns} message to ${peerJid} device ${deviceId} to confirm the session`);
    }
  }

  /**
   * Starts a new session with a device although we may have one, and tells
   * the device with an empty message. The caller has checked that we trust
   * the bundle's key.
   */
  function startNewSession(account, ns, jid, deviceId, bundle) {
    const { encrypted, skipped } = encryptMessage(accounts.get(account).store, ns, {
      ourJid: bareJidOf(account),
      body: null,
      recipients: [{ jid, deviceId, bundle, fresh: true }],
    });
    if (!encrypted.keys.length) {
      throw new Error(skipped[0]?.reason ?? "nothing to encrypt for");
    }
    sendEncryptedStanza(account, jid, [{ ns, encrypted }], false);
    log(`started a new ${ns} session with ${jid} device ${deviceId}`);
  }

  // When we last started a session because messages couldn't be read:
  // "<our jid> <ns> <jid> <device>" -> { at, wait }, and per account the
  // times it was for a device that hadn't used OMEMO with us before.
  const repairs = new Map();
  const unknownRepairs = new Map();

  /** Whether a repair with this device may start now; if so, it's counted. */
  function mayRepair(store, ourJid, ns, jid, deviceId) {
    const key = `${ourJid} ${ns} ${jid} ${deviceId}`;
    const time = now();
    const last = repairs.get(key);
    if (last && time - last.at < last.wait) {
      return false;
    }
    if (!store.session(ns, jid, deviceId) && store.deviceKey(jid, deviceId) === null) {
      const recent = (unknownRepairs.get(ourJid) ?? []).filter((t) => time - t < REPAIR_WAIT_MS);
      if (recent.length >= MAX_REPAIRS_UNKNOWN) {
        return false;
      }
      unknownRepairs.set(ourJid, [...recent, time]);
    }
    const again = last && time - last.at < REPAIR_WAIT_MAX_MS;
    repairs.set(key, { at: time, wait: again ? Math.min(last.wait * 2, REPAIR_WAIT_MAX_MS) : REPAIR_WAIT_MS });
    return true;
  }

  /**
   * After a message from this device that no session of ours can read: starts
   * a new session, so the next ones can be read. Only with a device on the
   * sender's list, whose published key is the one we know (or its first) and
   * that we encrypt to anyway; otherwise the user decides (/omemo reset).
   */
  async function repairSession(account, ns, jid, deviceId, peerJid) {
    const omemo = accounts.get(account);
    const store = omemo.store;
    const ourJid = bareJidOf(account);
    if (!mayRepair(store, ourJid, ns, jid, deviceId)) {
      return;
    }
    const no = (why) => log(`no new ${ns} session with ${jid} device ${deviceId}: ${why}`);
    const listed = jid === ourJid ? store.devices(ns, ourJid) : await omemo.getDevices(ns, jid);
    if (!listed.some((d) => d.id === deviceId)) {
      no("it isn't on the device list");
      return;
    }
    const bundle = await omemo.getBundle(ns, jid, deviceId);
    if (accounts.get(account) !== omemo) {
      return; // disconnected meanwhile
    }
    if (!bundle) {
      no("it hasn't published its keys");
      return;
    }
    const fingerprint = formatFingerprint(bundle.identityKey.curve25519);
    if (![null, fingerprint].includes(store.deviceKey(jid, deviceId)) && !chosenKey(store, jid, fingerprint)) {
      no("its published key isn't the one we know");
      return;
    }
    const decision = decideTrust(store, jid, deviceId, fingerprint);
    showOrKeep(account, peerJid, jid, decision.notices.map(noticeText));
    if (!decision.use) {
      no(`its key is ${decision.state}`);
      return;
    }
    startNewSession(account, ns, jid, deviceId, bundle);
    const conversation = conversationWith(account, peerJid);
    if (conversation) {
      say(conversation, `Started a new encrypted session with ${jid === ourJid ? "your" : `${jid}'s`} device ${deviceId}, because its last message couldn't be read. `
        + (jid === ourJid ? "You can still read that message on that device." : "If something is missing, ask them to send it again."));
    }
  }

  /**
   * What's wrong with a Message Carbon, if anything (XEP-0280 section 11).
   * Only our own account sends us carbons (no "from" means our own account,
   * RFC 6120 8.1.2.1), and only of our own messages: a "sent" one is from us,
   * a "received" one is to us. Checked before anything else looks at the
   * stanza, encrypted or not.
   *
   * @returns {string|null} why it's dropped; null for a good carbon, and for
   *   a stanza that isn't one.
   */
  function carbonProblem(account, stanza) {
    const carbons = elementChildren(stanza).filter(isCarbon);
    if (!carbons.length) {
      return null;
    }
    const ourJid = bareJidOf(account);
    // The server may have given this connection another address than the one set up.
    const ours = [ourJid, bare(account._connection?._jid?.jid)].filter(Boolean);
    const isOurs = (jid) => !jid || ours.includes(bare(jid));
    const outerFrom = stanza.attributes.from;
    if (!isOurs(outerFrom)) {
      return `dropped a forged carbon: it came from ${bare(outerFrom)}, not from ${ourJid}`;
    }
    for (const carbon of carbons) {
      const side = carbon.localName === "sent" ? "from" : "to";
      const jid = carbon.getElement(["forwarded", "message"])?.attributes[side];
      if (!isOurs(jid)) {
        return `dropped a "${carbon.localName}" carbon: the message in it is ${side} ${bare(jid)}, not ${side} ${ourJid}`;
      }
    }
    return null;
  }

  /**
   * The OMEMO message in an incoming stanza, directly or in the message a
   * Message Carbon forwards.
   *
   * @returns {{ target: object, elements: object[], isSent: boolean, sender: string, peerJid: string }|null}
   *   target: the message itself; isSent: a carbon of our own; peerJid: whose
   *   conversation it belongs to. null if there's no <encrypted> in it.
   */
  function omemoMessageIn(account, stanza) {
    const carbon = stanza.getChildren("sent").concat(stanza.getChildren("received")).find((c) => c.uri === NS_CARBONS);
    const isSent = carbon?.localName === "sent";
    const target = carbon ? carbon.getElement(["forwarded", "message"]) : stanza;
    const elements = elementChildren(target).filter((c) => c.localName === "encrypted" && namespaceOf({ ns: c.uri }));
    if (!elements.length) {
      return null;
    }
    const sender = target.attributes.from ?? bareJidOf(account);
    return { target, elements, isSent, sender, peerJid: bare(isSent ? target.attributes.to : sender) };
  }

  /**
   * Decrypts an incoming message (or carbon, checked by carbonProblem) in
   * place: the <encrypted> body replaces the fallback <body>, or a notice
   * does if decryption fails.
   *
   * @returns {"none"|"decrypted"|"failed"|"empty"} "empty": an empty OMEMO
   *   message, which shouldn't reach the conversation; "failed": a notice
   *   replaced the body.
   */
  function decryptInPlace(account, stanza) {
    const found = omemoMessageIn(account, stanza);
    const omemo = accounts.get(account);
    if (!found || !omemo?.store || !decrypts(account, found.peerJid)) {
      return "none";
    }
    const { target, elements, isSent, sender, peerJid } = found;
    const ourJid = bareJidOf(account);

    // One <encrypted> per namespace the sender used; take the one with a key
    // for this device, twomemo first.
    const parsed = elements
      .map((e) => safely("parsing an <encrypted> element", () => parseEncrypted(fromXmlNode(e, e.uri))))
      .filter(Boolean)
      .sort((a, b) => (a.namespace === "twomemo" ? -1 : 0) - (b.namespace === "twomemo" ? -1 : 0));
    const us = { jid: ourJid, deviceId: omemo.store.deviceId };
    const chosen = parsed.find((m) => findOurKey(m, us)) ?? parsed[0];
    if (parsed.length && !parsed.some((m) => findOurKey(m, us)) && parsed.every((m) => m.payload === null)) {
      // An empty message for another of this account's devices (e.g. a
      // session confirmation for our phone): nothing for us to show.
      log(`ignored an empty message from ${bare(sender)} meant for another device`);
      return "empty";
    }

    let text;
    let empty = false;
    let failed = false;
    let untrusted = false;
    let decision = null; // our trust in the key the message came with
    const judge = (key) => {
      decision ??= decideTrust(omemo.store, bare(sender), chosen.sid, fingerprintOfWireKey(chosen.namespace, key));
      return decision;
    };
    // Before a session with another key takes the current one's place.
    const acceptKey = (key) => {
      const current = keyOf(chosen.namespace, omemo.store.session(chosen.namespace, bare(sender), chosen.sid));
      const { state } = judge(key);
      return acceptsKey(omemo.store.trustOf(bare(sender), current), state);
    };
    try {
      if (!chosen) {
        throw new Error("the <encrypted> element is malformed");
      }
      const message = chosen;
      const result = decryptMessage(omemo.store, message, { ourJid, sender, acceptKey });
      if (result.body === null) {
        empty = true;
      }
      text = result.body;
      omemo.store.recordMessageFrom(bare(sender), message.sid);
      log(`decrypted a ${message.namespace} ${empty ? "empty message" : "message"} from ${bare(sender)} device ${message.sid}`);
      // Trust (milestone 5): note new or changed keys, and don't vouch for a
      // message from a device we don't trust.
      judge(result.peerIdentityKey);
      if (empty) {
        // Nothing of it is shown, but what it tells us about keys is.
        safely("showing a notice", () => showOrKeep(account, peerJid, bare(sender), decision.notices.map(noticeText)));
      } else {
        const lines = [...keptNotices(omemo.store, ourJid, peerJid), ...decision.notices.map(noticeText)].map((line) => `[OMEMO] ${line}`);
        if (!decision.use) {
          untrusted = true;
          lines.push(`[OMEMO] This message came from a device you don't trust (${bare(sender)} device ${message.sid}).`);
        }
        if (lines.length) {
          text = `${lines.join("\n")}\n${text}`;
        }
      }
      if (result.sessionStarted && result.current && decision.use && !isSent) {
        safely("confirming a new session", () => sendEmptyMessage(account, message.namespace, bare(sender), message.sid));
      }
      if (result.preKeyUsed !== null) {
        omemo.republishBundle(message.namespace).catch((e) => log(`ERROR: republishing our bundle failed: ${e?.message ?? e}`));
      }
    } catch (e) {
      failed = true;
      text = e instanceof OmemoError ? DECRYPT_NOTICES[e.code] : `[OMEMO] This message couldn't be read: ${e?.message ?? e}`;
      log(`couldn't decrypt a message from ${bare(sender)}: ${e?.message ?? e}`);
      if (decision) {
        safely("showing a notice", () => showOrKeep(account, peerJid, bare(sender), decision.notices.map(noticeText)));
      }
      if (e?.needsNewSession) {
        repairSession(account, chosen.namespace, bare(sender), chosen.sid, peerJid)
          .catch((err) => log(`starting a new session with ${bare(sender)} device ${chosen.sid} failed: ${err?.message ?? err}`));
      }
    }
    // Swap the fallback body (and any HTML version) for what we decrypted.
    target.children = target.children.filter((c) => c.type === "text" || (c.localName !== "body" && c.localName !== "html"));
    if (text !== null && text !== undefined) {
      target.addChild(Stanza.node("body", null, null, text));
    }
    // "failed" also for an untrusted sender: it gets no padlock.
    return empty ? "empty" : failed || untrusted ? "failed" : "decrypted";
  }

  /** Says in the chat that a message wasn't sent. */
  function showNotSent(conversation, why) {
    log(`ERROR: a message to ${conversation.to} was not sent: ${why}`);
    safely("showing a send error", () => conversation.writeMessage(conversation.name,
      `[OMEMO] Your message was not sent, because ${why}`, { system: true, error: true }));
  }

  conv.dispatchMessage = function (aMsg, aAction = false) {
    safely("dispatchMessage diagnostics", () => {
      log(`dispatchMessage hook fired: to ${this.to}, ${String(aMsg).length} characters, action ${Boolean(aAction)}`);
      tb.onOutgoing?.(this.id, String(aMsg));
    });
    let wants;
    try {
      wants = wantsEncryption(this._account, bare(this.to));
    } catch (e) {
      // Not knowing isn't a "no": don't send it unencrypted.
      showNotSent(this, `the add-on couldn't tell whether this chat is encrypted: ${e?.message ?? e}`);
      return undefined;
    }
    if (wants === "no" && !this._omemoQueue) {
      return originals.get("dispatchMessage").call(this, aMsg, aAction);
    }
    // Same /me handling as Thunderbird's own dispatchMessage.
    const text = aAction ? `/me${aMsg}` : String(aMsg);
    // One queue per conversation keeps rapid messages in order (4.3), also
    // with plaintext ones in between once the queue exists.
    this._omemoQueue = (this._omemoQueue ?? Promise.resolve())
      .then(async () => {
        const account = this._account;
        const peerJid = bare(this.to);
        let decision = wants;
        if (decision !== "no") {
          // Sent while OMEMO starts: wait until our own device lists are read.
          await started.get(account);
        }
        if (decision === "not-ready") {
          // The keys, and with them the choice for this chat, weren't loaded.
          decision = wantsEncryption(account, peerJid);
          if (decision === "not-ready") {
            throw new Error("OMEMO isn't ready for this account yet, so it can't tell whether this chat is encrypted. Try again in a moment.");
          }
        }
        let encrypt = decision === "yes";
        if (decision === "if-devices") {
          let { found, error } = await lookUpDevices(account, peerJid);
          if (found === false && accounts.get(account)?.store?.hasUsedOmemo(peerJid)) {
            // They used OMEMO before, so ask their server again before believing it.
            ({ found, error } = await lookUpDevices(account, peerJid, { refresh: true }));
            if (found === false) {
              throw new Error(`${peerJid} used OMEMO before, but their server lists no OMEMO devices for them now. Try again later, or type /omemo off to send this chat's messages unencrypted.`);
            }
          }
          if (found === null) {
            throw new Error(`couldn't check whether ${peerJid} uses OMEMO (${error}). Try again in a moment. To send this chat's messages unencrypted instead, type /omemo off.`);
          }
          encrypt = found;
        }
        if (!encrypt) {
          originals.get("dispatchMessage").call(this, aMsg, aAction);
          return;
        }
        await sendEncrypted(this, text);
      })
      .catch((e) => showNotSent(this, `it couldn't be encrypted: ${e?.message ?? e}`));
    delete this._typingState;
    return undefined;
  };

  acct.onConnection = function (...args) {
    const result = originals.get("onConnection").apply(this, args);
    safely("starting OMEMO", () => startAccount(this));
    return result;
  };

  acct._disconnect = function (...args) {
    safely("stopping OMEMO", () => {
      stopAccount(this);
    });
    return originals.get("_disconnect").apply(this, args);
  };

  acct.sendStanza = function (aStanza, ...rest) {
    safely("adding caps to presence", () => {
      // Our broadcast presence: no addressee, no type (available).
      if (aStanza?.qName === "presence" && !aStanza.attributes.to && !aStanza.attributes.type
          && !aStanza.getChildren("c").some((c) => c.uri === NS_CAPS)) {
        aStanza.addChild(Stanza.node("c", NS_CAPS, { hash: "sha-1", node: CAPS_NODE, ver: ver() }));
      }
    });
    return originals.get("sendStanza").call(this, aStanza, ...rest);
  };

  acct.onIQStanza = function (aStanza, ...rest) {
    if (safely("checking the stanza watches", () => deliverWatched(this, aStanza, "iq"))) {
      return undefined;
    }
    const handled = safely("answering disco#info for our caps", () => {
      const query = aStanza.getElement(["query"]);
      if (aStanza.attributes.type !== "get" || query?.uri !== NS_DISCO_INFO) {
        return false;
      }
      const node = query.attributes.node;
      if (node !== `${CAPS_NODE}#${ver()}`) {
        return false;
      }
      const children = [
        Stanza.node("identity", null, identity()),
        ...SupportedFeatures.map((feature) => Stanza.node("feature", null, { var: feature })),
      ];
      this.sendStanza(Stanza.iq("result", aStanza.attributes.id, aStanza.attributes.from,
        Stanza.node("query", NS_DISCO_INFO, { node }, children)));
      return true;
    });
    if (handled) {
      return undefined;
    }
    return originals.get("onIQStanza").call(this, aStanza, ...rest);
  };

  acct.onMessageStanza = function (aStanza, ...rest) {
    const problem = safely("checking a carbon", () => carbonProblem(this, aStanza));
    if (problem) {
      log(problem);
      return undefined;
    }
    if (safely("checking the stanza watches", () => deliverWatched(this, aStanza, "message"))) {
      return undefined;
    }
    const swallowed = safely("reading an OMEMO device list push", () => {
      const event = aStanza.getElement(["event"]);
      if (event?.uri !== NS_PUBSUB_EVENT) {
        return false;
      }
      const parsed = parseEvent(fromXmlNode(aStanza));
      if (!parsed || !DEVICE_LIST_NODES.has(parsed.node)) {
        return false;
      }
      const omemo = accounts.get(this);
      log(`device list push for ${parsed.node} from ${parsed.from ?? "our account"} to ${bareJidOf(this)}`);
      omemo?.handleEvent(parsed)
        .then(() => {
          const who = parsed.from ? bare(parsed.from) : bareJidOf(this);
          noDevicesUntil.delete(`${bareJidOf(this)} ${who}`);
          notifyConversations(this, who);
        })
        .catch((e) => log(`ERROR: handling a device list push failed: ${e?.message ?? e}`));
      return true;
    });
    if (swallowed) {
      return undefined;
    }
    if (safely("checking whether a message has to wait", () => mustWait(this, aStanza))) {
      held.set(this, [...(held.get(this) ?? []), [aStanza, ...rest]]);
      return undefined;
    }
    return receiveMessage(this, aStanza, rest);
  };

  /** Decrypts a message if it's ours to decrypt, and passes it on to Thunderbird. */
  function receiveMessage(account, aStanza, rest) {
    const outcome = safely("decrypting a message", () => decryptInPlace(account, aStanza));
    if (outcome === "empty") {
      return undefined;
    }
    if (outcome === "decrypted") {
      markEncrypted++;
      try {
        return originals.get("onMessageStanza").call(account, aStanza, ...rest);
      } finally {
        markEncrypted--;
      }
    }
    safely("onMessageStanza diagnostics", () => {
      const element = aStanza.getElement(["encrypted"]);
      const encrypted = element && [NS.oldmemo, NS.twomemo].includes(element.uri) ? element : null;
      log(`onMessageStanza hook fired: from ${aStanza.attributes.from}, type ${aStanza.attributes.type}, `
        + (encrypted ? `<encrypted> in ${encrypted.uri}` : "no OMEMO <encrypted>"));
      if (encrypted) {
        tb.onIncomingEncrypted?.(String(aStanza.attributes.from), { namespace: encrypted.uri, xml: encrypted.getXML() });
      }
    });
    return originals.get("onMessageStanza").call(account, aStanza, ...rest);
  }

  // While Thunderbird handles a message we decrypted, whatever it writes to a
  // conversation (the incoming message, or a carbon of our own) gets the
  // encrypted flag, so it shows a padlock like our local echo does.
  let markEncrypted = 0;
  const inheritedWriteMessage = conv.writeMessage;
  if (typeof inheritedWriteMessage === "function") {
    patchOwn(conv, "writeMessage", {
      value(who, text, properties) {
        if (markEncrypted > 0 && properties && !properties.system && !properties.error) {
          properties = { ...properties, isEncrypted: true };
        }
        return inheritedWriteMessage.call(this, who, text, properties);
      },
    });
  }

  // Thunderbird's own encryption button and status for XMPP 1:1 chats.
  if (states) {
    patchOwn(conv, "encryptionState", {
      get() {
        return safely("reading the encryption state", () => encryptionStateOf(this)) ?? states.NOT_SUPPORTED;
      },
    });
    patchOwn(conv, "initializeEncryption", {
      value() {
        safely("switching encryption on", () => {
          const omemo = accounts.get(this._account);
          const peerJid = bare(this.to);
          if (mode === null || !omemo?.store) {
            log(`encryption can't be switched on for ${peerJid} in this build`);
            return;
          }
          omemo.store.setEncryptionChoice(peerJid, "on");
          log(`encryption switched on for ${peerJid}`);
          notifyConversation(this);
        });
      },
    });
  }

  const MODE_NAMES = {
    manual: "off unless switched on per chat",
    available: "always use OMEMO when available",
    always: "always use OMEMO",
  };

  /** Writes a line from the add-on into a conversation. */
  function say(conversation, text) {
    conversation.writeMessage(conversation.name, `[OMEMO] ${text}`, { system: true, noLog: true });
  }

  /**
   * Shows lines about aboutJid's keys (peerJid's, or our own other devices')
   * in the open chat with peerJid, or keeps them for the next message.
   */
  function showOrKeep(account, peerJid, aboutJid, lines) {
    const conversation = conversationWith(account, peerJid);
    for (const line of lines) {
      if (conversation) {
        say(conversation, line);
      } else {
        accounts.get(account).store.keepNotice(aboutJid, line);
      }
    }
  }

  /**
   * Shows a line about one of our accounts in its open one-to-one chats, or
   * keeps it for the next message.
   */
  function tellAccount(account, line) {
    const open = [...(account._conv?.values?.() ?? [])].filter((c) => conv.isPrototypeOf(c));
    for (const conversation of open) {
      say(conversation, line);
    }
    if (!open.length) {
      accounts.get(account)?.store?.keepNotice(bareJidOf(account), line);
    }
  }

  /**
   * Tells the user that one of our accounts has a new device, which gets a
   * copy of what they send, and learns its key so /omemo can show it.
   */
  function announceOwnDevice(account, omemo, { id, label }) {
    const store = omemo.store;
    const ourJid = bareJidOf(account);
    tellAccount(account, `Your account ${ourJid} has a new device: ${id}${label ? ` ("${label}")` : ""}. `
      + (store.hasVerified(ourJid)
        ? `Messages aren't encrypted to it until you check it: /omemo verify ${id} or /omemo trust ${id}. `
        : "The messages you send are encrypted to it too. ")
      + `/omemo shows its fingerprint. If you didn't add it yourself, type /omemo distrust ${id} and change your account's password.`);
    const [ns] = listedIn(store, ourJid, id);
    omemo.getBundle(ns, ourJid, id).then((bundle) => {
      if (bundle && accounts.get(account) === omemo && store.deviceKey(ourJid, id) === null) {
        decideTrust(store, ourJid, id, formatFingerprint(bundle.identityKey.curve25519)); // its notice would say the same again
      }
    }).catch((e) => log(`couldn't get the key of our new device ${id}: ${e?.message ?? e}`));
  }

  /** The lines showOrKeep kept that belong in a chat with peerJid; they're then forgotten. */
  function keptNotices(store, ourJid, peerJid) {
    return [...new Set([peerJid, ourJid])].flatMap((jid) => store.takeNotices(jid));
  }

  /**
   * The /omemo command: status, on/off/default for this chat, trust, or
   * the add-on's page (help, qr).
   *
   * @returns {boolean} whether the command applied (an XMPP 1:1 chat).
   */
  function runCommand(conversation, args) {
    if (!conv.isPrototypeOf(conversation)) {
      return false;
    }
    const account = conversation._account;
    const omemo = accounts.get(account);
    const peerJid = bare(conversation.to);
    const word = String(args ?? "").trim().toLowerCase();
    // The add-on's page needs nothing from this account.
    const pages = { help: ["instructions", "the instructions"], qr: ["verify", "the QR code for your phone"] };
    if (word in pages) {
      const [section, what] = pages[word];
      if (tb.onShowPage) {
        tb.onShowPage(section);
        say(conversation, `Opening ${what} in a new tab.`);
      } else {
        say(conversation, `See ${what} in Add-ons and Themes > OMEMO > Options.`);
      }
      return true;
    }
    if (!omemo?.store) {
      say(conversation, "OMEMO isn't ready for this account yet.");
      return true;
    }
    // Trust can be set whatever the encryption setting.
    const [verb, deviceArg, ...fingerprintWords] = word.split(/\s+/);
    if (["verify", "trust", "distrust"].includes(verb)) {
      setDeviceTrust(conversation, omemo, peerJid, verb, deviceArg, fingerprintWords.join(""));
      return true;
    }
    if (verb === "remove") {
      removeOwnDevice(conversation, omemo, deviceArg);
      return true;
    }
    if (verb === "reset") {
      resetSession(conversation, omemo, peerJid, deviceArg);
      return true;
    }
    if (mode === null && word !== "" && word !== "status") {
      say(conversation, "This build doesn't let you change encryption per chat.");
      return true;
    }
    const choices = { on: "on", off: "off", default: null };
    if (word in choices) {
      omemo.store.setEncryptionChoice(peerJid, choices[word]);
      notifyConversation(conversation);
      say(conversation, word === "on"
        ? "Encryption is on for this chat."
        : word === "off"
          ? "Encryption is off for this chat: messages go out unencrypted."
          : `This chat follows your setting again (${MODE_NAMES[mode]}).`);
      return true;
    }
    if (word !== "" && word !== "status") {
      say(conversation, "Usage: /omemo [on | off | default | status | help | qr | verify <fingerprint or link> | verify <device> [fingerprint] | trust <device> | distrust <device> | reset <device> | remove <device>]. Type /omemo help for what each one does.");
      return true;
    }
    // Status, once we know the contact's devices.
    lookUpDevices(account, peerJid).then(({ found, error }) => {
      const store = omemo.store;
      const ourJid = bareJidOf(account);
      const wants = wantsEncryption(account, peerJid);
      const lines = [
        `Setting: ${mode === null ? "test build (fixed list)" : MODE_NAMES[mode]}; this chat: ${store.encryptionChoice(peerJid) ?? "follows the setting"}.`,
        heldBackWithoutDevices(account, peerJid)
          ? `Messages to ${peerJid} are held back: they used OMEMO before, but we know of no OMEMO devices of theirs now. /omemo off sends them unencrypted.`
          : `Messages to ${peerJid} are ${wants === "yes" || (wants === "if-devices" && knownToHaveDevices(account, peerJid)) ? "encrypted" : "not encrypted"}.`,
        `This Thunderbird: device ${store.deviceId}, fingerprint ${formatFingerprint(store.identityKeyPair().publicKey.curve25519)}`,
      ];
      const contact = deviceLines(store, peerJid, conversation);
      lines.push(contact.length ? `${peerJid}'s devices:`
        : found === null ? `${peerJid}'s OMEMO devices couldn't be looked up just now (${error}).`
          : `${peerJid} has no OMEMO devices.`, ...contact);
      const own = deviceLines(store, ourJid, conversation);
      if (own.length) {
        // Not "(jid):", which Thunderbird turns into a frowning smiley.
        lines.push(`Your other devices, on ${ourJid}:`, ...own);
      }
      if ([...contact, ...own].some((l) => l.includes(QUIET))) {
        lines.push("Every app install is its own device, and old installs stay listed. A device you haven't heard from lately is most likely an old install.");
      }
      say(conversation, lines.join("\n"));
    }).catch((e) => say(conversation, `Couldn't get the status: ${e?.message ?? e}`));
    return true;
  }

  // The fingerprint each chat last showed for a device, for comparing:
  // conversation -> "<jid> <device>" -> fingerprint. The notice about a
  // changed key doesn't count: it can come while the user is comparing.
  const shownKeys = new WeakMap();
  function noteShown(conversation, jid, deviceId, fingerprint) {
    if (!shownKeys.has(conversation)) {
      shownKeys.set(conversation, new Map());
    }
    shownKeys.get(conversation).set(`${jid} ${deviceId}`, fingerprint);
  }

  /**
   * One line per device a JID lists (other than this Thunderbird), most
   * recently heard from first: its number, label or namespace, when its last
   * message came, fingerprint and trust. They're for showing in `conversation`.
   */
  function deviceLines(store, jid, conversation) {
    const twomemo = store.devices("twomemo", jid);
    const oldmemo = store.devices("oldmemo", jid);
    const ids = [...new Set([...twomemo, ...oldmemo].map((d) => d.id))].filter((id) => id !== store.deviceId);
    const last = (id) => store.lastMessageFrom(jid, id) ?? -1;
    const usable = ids.filter((id) => {
      const fp = store.deviceKey(jid, id);
      const state = fp ? store.trustOf(jid, fp) : null;
      return state !== "undecided" && state !== "distrusted";
    });
    const stale = staleAmong(store, jid, usable);
    return ids.sort((a, b) => last(b) - last(a)).map((id) => {
      const label = twomemo.find((d) => d.id === id)?.label;
      const kind = label ? `"${label}"` : twomemo.some((d) => d.id === id) ? "newer OMEMO" : "older OMEMO";
      const fp = store.deviceKey(jid, id);
      const trust = fp ? `${fp} (${TRUST_DESCRIPTIONS[store.trustOf(jid, fp)] ?? "unknown"})` : "fingerprint not known yet";
      const skipped = stale.has(id) ? `; left out when encrypting (silent over ${STALE_AFTER_MS / 86400000} days)` : "";
      if (fp) {
        noteShown(conversation, jid, id, fp);
      }
      // A key that waits for the user's decision, while we go on with the one before it.
      const ns = listedIn(store, jid, id)[0];
      const inUse = keyOf(ns, store.session(ns, jid, id));
      const earlier = fp && !usableKey(store, jid, fp) && usableKey(store, jid, inUse)
        ? `; messages still go to the key it had before, ${inUse} (${TRUST_DESCRIPTIONS[store.trustOf(jid, inUse)]})` : "";
      return `- device ${id}, ${kind}: ${heardFrom(store.lastMessageFrom(jid, id))}; ${trust}${earlier}${skipped}`;
    });
  }

  // How long without a message before /omemo status flags a device.
  const QUIET_AFTER_MS = 30 * 24 * 60 * 60 * 1000;
  const QUIET = "no messages";

  /** "last message 3 hours ago", or a no-messages note. */
  function heardFrom(time) {
    if (time === null) {
      return `${QUIET} from it yet`;
    }
    const minutes = Math.max(0, Math.round((now() - time) / 60000));
    const ago = minutes < 2 ? "just now"
      : minutes < 120 ? `${minutes} minutes ago`
        : minutes < 48 * 60 ? `${Math.round(minutes / 60)} hours ago`
          : `${Math.round(minutes / (24 * 60))} days ago`;
    return now() - time > QUIET_AFTER_MS ? `${QUIET} for ${ago.replace(" ago", "")}` : `last message ${ago}`;
  }

  /**
   * /omemo remove <device>: takes one of this account's old installs off our
   * device lists (milestone 6).
   */
  function removeOwnDevice(conversation, omemo, deviceArg) {
    const store = omemo.store;
    const account = conversation._account;
    const ourJid = bareJidOf(account);
    if (!deviceArg) {
      say(conversation, "Add a device number: /omemo remove <device>. Type /omemo to see your other devices.");
      return;
    }
    const deviceId = Number(deviceArg);
    if (deviceId === store.deviceId) {
      say(conversation, `Device ${deviceId} is this Thunderbird, which can't remove itself.`);
      return;
    }
    const ours = ["twomemo", "oldmemo"].some((ns) => store.devices(ns, ourJid).some((d) => d.id === deviceId));
    if (!Number.isInteger(deviceId) || !ours) {
      say(conversation, `Device ${deviceArg} isn't one of your devices (${ourJid}). Only your own devices can be removed; type /omemo to see them.`);
      return;
    }
    omemo.removeOwnDevice(deviceId).then((removed) => {
      notifyConversations(account);
      say(conversation, removed.length
        ? `Removed device ${deviceId} from your device list. If that app is still in use, it adds itself back the next time it connects.`
        : `Device ${deviceId} was already off your device list.`);
    }).catch((e) => say(conversation, `Couldn't remove device ${deviceId}: ${e?.message ?? e}`));
  }

  /**
   * /omemo verify|trust|distrust <device> [fingerprint]: sets our trust in a
   * device of the contact's (or one of our own) by its current key.
   */
  function setDeviceTrust(conversation, omemo, peerJid, verb, deviceArg, fingerprintArg) {
    const store = omemo.store;
    const ourJid = bareJidOf(conversation._account);
    if (!deviceArg) {
      say(conversation, verb === "verify"
        ? "Add the device's fingerprint (or its verification link, or its number): /omemo verify <fingerprint>. Type /omemo to see the devices."
        : `Add a device number: /omemo ${verb} <device>. Type /omemo to see the device numbers.`);
      return;
    }
    if (verb === "verify" && !/^\d+$/.test(deviceArg)) {
      verifyPasted(conversation, omemo, peerJid, `${deviceArg}${fingerprintArg}`);
      return;
    }
    const { jid, deviceId } = findDevice(conversation, store, peerJid, deviceArg) ?? {};
    if (!jid) {
      return;
    }
    (async () => {
      const fp = await fingerprintOf(omemo, jid, deviceId);
      if (verb === "verify" && fingerprintArg && fingerprintArg.replace(/\s/g, "") !== fp.replace(/ /g, "")) {
        noteShown(conversation, jid, deviceId, fp);
        say(conversation, `That fingerprint doesn't match device ${deviceId}'s key (${fp}). Not verified.`);
        return;
      }
      // By number, the user means the fingerprint they saw.
      const shown = shownKeys.get(conversation)?.get(`${jid} ${deviceId}`) ?? fp;
      if (verb !== "distrust" && !fingerprintArg && shown !== fp) {
        noteShown(conversation, jid, deviceId, fp);
        say(conversation, `Device ${deviceId}'s key has changed since its fingerprint was shown here, so nothing was ${verb === "verify" ? "verified" : "approved"}. `
          + `It's now ${fp}. Compare that one, then type /omemo ${verb} ${deviceId} again.`);
        return;
      }
      const which = `${jid === ourJid ? "Your" : `${jid}'s`} device ${deviceId} (${fp})`;
      if (verb === "trust" && store.trustOf(jid, fp) === "verified") {
        say(conversation, `${which} is already verified, so nothing changed.`);
        return;
      }
      const state = { verify: "verified", trust: "trusted", distrust: "distrusted" }[verb];
      setKeyTrust(store, ourJid, jid, deviceId, fp, state);
      notifyConversation(conversation);
      say(conversation, `${which} is now ${TRUST_DESCRIPTIONS[state]}.`);
    })().catch((e) => say(conversation, `Couldn't ${verb} device ${deviceId}: ${e?.message ?? e}`));
  }

  /**
   * The device with this number, the contact's or one of our own; says so in
   * the chat if there's none.
   *
   * @returns {{ jid: string, deviceId: number }|null}
   */
  function findDevice(conversation, store, peerJid, deviceArg) {
    const ourJid = bareJidOf(conversation._account);
    const deviceId = Number(deviceArg);
    const jid = [peerJid, ourJid].find((j) => deviceKnown(store, j, deviceId));
    if (!Number.isInteger(deviceId) || !jid) {
      say(conversation, `There's no device ${deviceArg} for ${peerJid} (or for you). Type /omemo to see the device numbers.`);
      return null;
    }
    return { jid, deviceId };
  }

  /**
   * /omemo reset <device>: starts a new session with a device of the
   * contact's (or one of our own) from the keys it publishes. The old one is
   * kept for messages still under way.
   */
  function resetSession(conversation, omemo, peerJid, deviceArg) {
    const store = omemo.store;
    const account = conversation._account;
    const ourJid = bareJidOf(account);
    if (!deviceArg) {
      say(conversation, "Add a device number: /omemo reset <device>. Type /omemo to see the device numbers.");
      return;
    }
    const { jid, deviceId } = findDevice(conversation, store, peerJid, deviceArg) ?? {};
    if (!jid) {
      return;
    }
    const which = `${jid === ourJid ? "your" : `${jid}'s`} device ${deviceId}`;
    (async () => {
      // The format we write to it in (as recipientsByNamespace picks it), and
      // any other one it has written to us in.
      const inUse = listedIn(store, jid, deviceId).filter((ns, i) => i === 0 || store.session(ns, jid, deviceId));
      const bundles = [];
      for (const ns of inUse) {
        const bundle = await omemo.getBundle(ns, jid, deviceId);
        if (bundle) {
          bundles.push([ns, bundle]);
        }
      }
      if (!bundles.length) {
        throw new Error(inUse.length ? "it hasn't published its keys" : "it isn't on the device list any more");
      }
      if (accounts.get(account) !== omemo) {
        throw new Error("the connection was lost");
      }
      for (const [ns, bundle] of bundles) {
        const decision = decideTrust(store, jid, deviceId, formatFingerprint(bundle.identityKey.curve25519));
        for (const notice of decision.notices) {
          say(conversation, noticeText(notice));
        }
        if (!decision.use) {
          throw new Error(`it isn't trusted. Type /omemo verify ${deviceId} or /omemo trust ${deviceId} first`);
        }
        startNewSession(account, ns, jid, deviceId, bundle);
        repairs.set(`${ourJid} ${ns} ${jid} ${deviceId}`, { at: now(), wait: REPAIR_WAIT_MS });
      }
      say(conversation, `Started a new encrypted session with ${which}.`);
    })().catch((e) => say(conversation, `No new session with ${which}: ${e?.message ?? e}.`));
  }

  /** The namespaces whose device list for `jid` has this device. */
  function listedIn(store, jid, deviceId) {
    return ["twomemo", "oldmemo"].filter((ns) => store.devices(ns, jid).some((d) => d.id === deviceId));
  }

  /** A device counts if it's on a device list or we've seen its key. */
  function deviceKnown(store, jid, deviceId) {
    return listedIn(store, jid, deviceId).length > 0 || store.deviceKey(jid, deviceId) !== null;
  }

  /** The devices `jid` lists, other than this Thunderbird. */
  function listedDevices(store, jid) {
    const ids = [...store.devices("twomemo", jid), ...store.devices("oldmemo", jid)].map((d) => d.id);
    return [...new Set(ids)].filter((id) => id !== store.deviceId);
  }

  /**
   * A device's fingerprint: the key it last used with us, or, if it hasn't
   * sent us anything yet, the key in its published bundle.
   *
   * @throws if the device hasn't published its keys.
   */
  async function fingerprintOf(omemo, jid, deviceId) {
    const store = omemo.store;
    let fp = store.deviceKey(jid, deviceId);
    if (fp === null) {
      const ns = listedIn(store, jid, deviceId)[0] ?? "twomemo";
      const bundle = await omemo.getBundle(ns, jid, deviceId);
      if (!bundle) {
        throw new Error(`device ${deviceId} hasn't published its keys`);
      }
      fp = formatFingerprint(bundle.identityKey.curve25519);
      store.setDeviceKey(jid, deviceId, fp);
    }
    return fp;
  }

  /** A pasted fingerprint as 64 hex digits, or null (Conversations' "05" key-type prefix is dropped). */
  function hexOf(text) {
    const hex = String(text).replace(/[\s:]/g, "").toLowerCase();
    return /^(05)?[0-9a-f]{64}$/.test(hex) ? hex.slice(-64) : null;
  }

  /**
   * /omemo verify <fingerprint> or <link>: verifies whichever of the
   * contact's (or our own) devices has that key. The link is the one
   * Conversations, Cheogram and Snikket share, and our QR code holds:
   * xmpp:<jid>?omemo-sid-<device>=<fingerprint>[;...].
   */
  function verifyPasted(conversation, omemo, peerJid, text) {
    const store = omemo.store;
    const ourJid = bareJidOf(conversation._account);
    let wanted; // [{ jid, deviceId|null, hex }]
    if (text.startsWith("xmpp:")) {
      const match = /^xmpp:([^?]+)\?(.+)$/.exec(text);
      let jid = null;
      try {
        jid = match ? bare(decodeURIComponent(match[1])) : null;
      } catch {
        // a malformed %-escape
      }
      const params = match ? match[2].split(/[;&]/).map((p) => /^omemo-sid-(\d+)=([0-9a-f]+)$/.exec(p)).filter(Boolean) : [];
      wanted = params.map(([, id, fp]) => ({ jid, deviceId: Number(id), hex: hexOf(fp) })).filter((w) => w.hex);
      if (!jid || !wanted.length) {
        say(conversation, "That isn't a verification link (it should look like xmpp:name@server?omemo-sid-123=...). Nothing was verified.");
        return;
      }
      if (jid !== peerJid && jid !== ourJid) {
        say(conversation, `That link is for ${jid}, not ${peerJid}. Open the chat with ${jid} and paste it there. Nothing was verified.`);
        return;
      }
    } else {
      const hex = hexOf(text);
      if (!hex) {
        say(conversation, "That isn't a fingerprint (64 letters and digits, spaces allowed) or a verification link. Nothing was verified.");
        return;
      }
      wanted = [{ jid: null, deviceId: null, hex }];
    }
    (async () => {
      const done = [];
      const mismatched = [];
      for (const w of wanted) {
        const jids = w.jid ? [w.jid] : [peerJid, ourJid];
        let found = false;
        for (const jid of jids) {
          const ids = w.deviceId !== null ? [w.deviceId].filter((id) => deviceKnown(store, jid, id)) : listedDevices(store, jid);
          for (const id of ids) {
            let fp;
            try {
              fp = await fingerprintOf(omemo, jid, id);
            } catch (e) {
              log(`verify: no key for ${jid} device ${id}: ${e?.message ?? e}`);
              continue;
            }
            if (fp.replace(/ /g, "") === w.hex) {
              setKeyTrust(store, ourJid, jid, id, fp, "verified");
              done.push(`${jid === ourJid ? "Your" : `${jid}'s`} device ${id} (${fp})`);
              found = true;
            } else if (w.deviceId !== null) {
              mismatched.push(`device ${id}'s key is ${fp}`);
              found = true;
            }
          }
        }
        if (!found && w.deviceId !== null) {
          mismatched.push(`there's no device ${w.deviceId}`);
        }
      }
      if (done.length) {
        notifyConversation(conversation);
      }
      const lines = [];
      if (done.length) {
        lines.push(`${done.join(", ")} ${done.length === 1 ? "is" : "are"} now verified.`);
      }
      if (mismatched.length) {
        lines.push(`Not verified: the link doesn't match (${mismatched.join("; ")}).`);
      }
      if (!done.length && !mismatched.length) {
        lines.push(`None of ${peerJid}'s devices (or yours) has that fingerprint. Nothing was verified. Type /omemo to see their fingerprints.`);
      }
      say(conversation, lines.join("\n"));
    })().catch((e) => say(conversation, `Couldn't verify: ${e?.message ?? e}`));
  }

  /**
   * The contact's devices not verified yet (distrusted ones left out), most
   * recently heard from first, each with its fingerprint. Devices without
   * published keys are skipped.
   */
  async function unverifiedDevices(omemo, jid) {
    const store = omemo.store;
    const last = (id) => store.lastMessageFrom(jid, id) ?? -1;
    const out = [];
    for (const id of listedDevices(store, jid).sort((a, b) => last(b) - last(a))) {
      let fp;
      try {
        fp = await fingerprintOf(omemo, jid, id);
      } catch (e) {
        log(`verify: no key for ${jid} device ${id}: ${e?.message ?? e}`);
        continue;
      }
      const state = store.trustOf(jid, fp);
      if (state !== "verified" && state !== "distrusted") {
        out.push({ id, fp });
      }
    }
    return out;
  }

  /** The open 1:1 chat of `account` with `jid`, if any. */
  function conversationWith(account, jid) {
    return [...(account._conv?.values?.() ?? [])].find((c) => bare(c.to) === jid) ?? null;
  }

  /**
   * Thunderbird's own Verify Identity (the contact's right-click menu, the
   * Encryption Status menu, the contact tooltip): one device at a time, the
   * fingerprint shown in Thunderbird's "They match / They don't match"
   * window. Same shape as jsProtoHelper's _startVerification.
   */
  async function startVerification(account, peerJid) {
    const omemo = accounts.get(account);
    if (!omemo?.store) {
      throw new Error("OMEMO isn't ready for this account yet.");
    }
    const pending = await unverifiedDevices(omemo, peerJid);
    if (!pending.length) {
      throw new Error(`${peerJid} has no devices left to verify.`);
    }
    const { id, fp } = pending[0];
    const which = pending.length > 1 ? ` (1 of ${pending.length} devices not verified yet)` : "";
    const tell = (text) => {
      const conversation = conversationWith(account, peerJid);
      if (conversation) {
        say(conversation, text);
      }
    };
    return {
      subject: peerJid,
      challenge: fp,
      challengeDescription:
        `Device ${id} of ${peerJid}${which}. Compare this with the fingerprint that device shows for itself: ` +
        `in Conversations, Cheogram or Snikket it's the account's own OMEMO key; in OMEMO for Thunderbird, type /omemo and read "This Thunderbird".`,
      handleResult(matches) {
        safely("finishing a verification", () => {
          const store = omemo.store;
          if (store.deviceKey(peerJid, id) !== fp) {
            tell(`Device ${id}'s key changed while you were comparing, so it wasn't verified. Try Verify Identity again.`);
            return;
          }
          if (!matches) {
            setKeyTrust(store, bareJidOf(account), peerJid, id, fp, "distrusted");
            notifyConversations(account, peerJid);
            showOrKeep(account, peerJid, peerJid, [
              `${peerJid}'s device ${id} (${fp}) is now distrusted, because you said its fingerprint doesn't match: messages aren't encrypted to it, and someone may be listening in. `
              + `If you compared the wrong device, type /omemo trust ${id} to undo this.`,
            ]);
            return;
          }
          setKeyTrust(store, bareJidOf(account), peerJid, id, fp, "verified");
          notifyConversations(account, peerJid);
          const more = pending.length - 1;
          tell(`${peerJid}'s device ${id} (${fp}) is now verified.${more ? ` ${more} more of their devices to go: choose Verify Identity again.` : ""}`);
        });
      },
      cancel() {},
      cancelPromise: new Promise(() => {}),
    };
  }

  /**
   * For the Encryption Status menu's Verify Identity item: "none" (not an
   * XMPP 1:1 chat with OMEMO devices), "unverified" or "verified".
   */
  async function verifyState(conversation) {
    if (!conv.isPrototypeOf(conversation) || !accounts.get(conversation._account)?.store) {
      return "none";
    }
    const account = conversation._account;
    const peerJid = bare(conversation.to);
    if ((await lookUpDevices(account, peerJid)).found !== true) {
      return "none";
    }
    return allVerified(account, peerJid) ? "verified" : "unverified";
  }

  /** The next device to verify in a chat, as startVerification gives it. */
  function verification(conversation) {
    if (!conv.isPrototypeOf(conversation)) {
      return Promise.reject(new Error("Verify Identity works in XMPP one-to-one chats."));
    }
    return startVerification(conversation._account, bare(conversation.to));
  }

  // Thunderbird's Verify Identity for XMPP contacts (Thunderbird 117+:
  // jsProtoHelper's account buddies call these).
  const buddy = xmppBase.XMPPAccountBuddyPrototype;
  if (states && buddy) {
    patchOwn(buddy, "canVerifyIdentity", {
      async value() {
        const account = this._account;
        if (!accounts.get(account)?.store) {
          return false;
        }
        return (await lookUpDevices(account, bare(this.userName))).found === true;
      },
    });
    patchOwn(buddy, "_identityVerified", {
      async value() {
        return Boolean(accounts.get(this._account)?.store) && allVerified(this._account, bare(this.userName));
      },
    });
    patchOwn(buddy, "_startVerification", {
      value() {
        return startVerification(this._account, bare(this.userName));
      },
    });
  }

  /**
   * This Thunderbird's device on each ready account, for the options page's
   * "verify on your phone" QR codes.
   *
   * @returns {{ jid: string, deviceId: number, fingerprint: string, uri: string }[]}
   */
  function ownDevices() {
    const out = [];
    for (const [account, omemo] of accounts) {
      if (omemo.store) {
        const jid = bareJidOf(account);
        const fingerprint = formatFingerprint(omemo.store.identityKeyPair().publicKey.curve25519);
        out.push({ jid, deviceId: omemo.store.deviceId, fingerprint, uri: verificationUri(jid, [{ deviceId: omemo.store.deviceId, fingerprint }]) });
      }
    }
    return out.sort((a, b) => a.jid.localeCompare(b.jid));
  }

  /** Changes the mode (from the options page); redraws every chat's lock. */
  function updateSettings(settings) {
    const next = settings?.mode ?? null;
    if (next !== null && !MODES.includes(next)) {
      throw new Error(`Unknown encryption mode "${next}".`);
    }
    mode = next;
    log(`encryption setting: ${mode === null ? "test build (fixed list)" : MODE_NAMES[mode]}`);
    for (const account of accounts.keys()) {
      notifyConversations(account);
    }
  }

  // Accounts that connected before we were installed.
  for (const account of safely("listing connected accounts", () => tb.connectedAccounts?.() ?? []) ?? []) {
    safely("starting OMEMO for a connected account", () => startAccount(account));
  }
  log(`hooks installed; caps ver ${ver()}`);

  return {
    accounts,
    runCommand,
    updateSettings,
    ownDevices,
    verifyState,
    verification,
    saveAll,
    addFeatures,
    watchStanzas,
    bareJidOf,
    async uninstall() {
      watches.clear();
      for (const [proto, name] of targets) {
        proto[name] = originals.get(name);
      }
      for (const { obj, name, previous } of ownPatches.reverse()) {
        if (previous) {
          Object.defineProperty(obj, name, previous);
        } else {
          delete obj[name];
        }
      }
      for (const f of addedFeatures) {
        const i = SupportedFeatures.indexOf(f);
        if (i >= 0) {
          SupportedFeatures.splice(i, 1);
        }
      }
      // Messages still waiting for keys: Thunderbird shows them as they came.
      for (const [account, messages] of held) {
        for (const args of messages) {
          safely("passing on a message that waited", () => originals.get("onMessageStanza").apply(account, args));
        }
      }
      held.clear();
      await Promise.all([...accounts.keys()].map((a) => stopAccount(a)));
      await Promise.all(pendingSaves);
      maintenanceTimers.clear();
    },
  };
}
