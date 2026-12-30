/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Experiment API implementation. This file runs in the privileged
 * "addon_parent" scope declared in manifest.json's experiment_apis entry,
 * which is what lets it reach into Thunderbird's internal chat modules the
 * same way in-tree code (e.g. chat/modules/OTR.sys.mjs) does.
 *
 * It only does what needs this scope: load the bundled core
 * (dist/omemo-core.mjs) and Thunderbird's modules, and hand them to the
 * core's installBridge (src/omemo/bridge.js), which holds all the hooks
 * and is tested in Node against a fake Thunderbird. Confirmed in
 * Thunderbird on 2026-09-25: the modules load, the hook targets exist and
 * fire, and the core's self-test passes (docs/STATUS.md).
 *
 * Neither hook exists as a stable, versioned WebExtension API today, which is
 * exactly why this needs an Experiment. Expect to revisit the hooks on
 * Thunderbird upgrades; see docs/PLAN.md "Open risks worth tracking".
 */

var { ExtensionCommon } = ChromeUtils.importESModule(
  "resource://gre/modules/ExtensionCommon.sys.mjs"
);

const XMPP_BASE_URL = "resource:///modules/xmpp-base.sys.mjs";
const XMPP_XML_URL = "resource:///modules/xmpp-xml.sys.mjs";
const IM_SERVICES_URL = "resource:///modules/IMServices.sys.mjs";
const TIMER_URL = "resource://gre/modules/Timer.sys.mjs";
const EXTENSION_SUPPORT_URL = "resource:///modules/ExtensionSupport.sys.mjs";

// The core, bundled by scripts/build.mjs, loads from the add-on's own files
// through a resource:// name (docs/TASKS.md 3.1). Gecko caches ES modules by
// URL, even across restarts (0.0.7 got 0.0.6's core that way), so each load
// uses a fresh name, and the core's version is checked against ours.
const RESOURCE_PREFIX = "thunderbird-omemo";
let _resourceName = null;

let _core = null;
let _bridge = null;
// Names of the commands added with addHintCommand.
const _hintCommands = new Set();

// The encryption setting from the options page (docs/TASKS.md 4.1); the
// background script sends it with setSettings, possibly before install().
// Opt-in by default: nothing is encrypted until the user switches a chat on
// (the maintainer's decision, 2026-09-25; this replaced the test1/test2-only list of
// the first test builds).
let _settings = { mode: "manual" };

// The /omemo chat command, for XMPP 1:1 chats.
const PRPL_XMPP = "prpl-jabber";
let _commandRegistered = false;

// Listeners from the background script. Module-level, because the bridge
// is installed once for the whole add-on.
const _outgoingSinks = new Set();
const _incomingSinks = new Set();
const _diagnosticSinks = new Set();
const _pageSinks = new Set();
const _stanzaSinks = new Set();
const _connectedSinks = new Set();

// onAccountConnected: Thunderbird's "account-connected" notification, sent
// once an account's roster has arrived (jsProtoHelper's reportConnected),
// for XMPP accounts. Observed only while the background listens.
const _connectedObserver = {
  observe(subject) {
    safely("reporting a connected account", () => {
      if (subject?.protocol?.id !== PRPL_XMPP) {
        return;
      }
      const account = subject.prplAccount?.wrappedJSObject ?? subject.prplAccount;
      fireAll(_connectedSinks, _bridge?.bareJidOf(account) ?? String(subject.normalizedName ?? ""));
    });
  },
};
let _observingConnects = false;

function observeConnects(on) {
  if (on === _observingConnects) {
    return;
  }
  _observingConnects = on;
  safely("watching for connected accounts", () => {
    if (on) {
      Services.obs.addObserver(_connectedObserver, "account-connected");
    } else {
      Services.obs.removeObserver(_connectedObserver, "account-connected");
    }
  });
}

// onChatContactsChanged: Thunderbird's "contact-tag-added" notification, sent
// when a chat contact lands in a group (a new contact, or one Thunderbird moved
// back to its server group at connect), so the per-account groups can be put
// right again. No details: the background script just runs chatGroups again.
const _groupSinks = new Set();
const _groupObserver = {
  observe() {
    fireAll(_groupSinks);
  },
};
let _observingGroups = false;

function observeGroups(on) {
  if (on === _observingGroups) {
    return;
  }
  _observingGroups = on;
  safely("watching chat contact groups", () => {
    if (on) {
      Services.obs.addObserver(_groupObserver, "contact-tag-added");
    } else {
      Services.obs.removeObserver(_groupObserver, "contact-tag-added");
    }
  });
}

// A section per account in Thunderbird's chat contact list
// (src/contacts/chat-sections.js holds the list work): set by chatSections
// from the options page's choice. Each main window (messenger.xhtml) gets
// the sections when it opens and whenever chat contacts or accounts change;
// Online contacts and Offline contacts are hidden by a style sheet meanwhile.
const SECTIONS_LISTENER = "thunderbird-omemo-chat-sections";
const SECTIONS_WINDOW_URL = "chrome://messenger/content/messenger.xhtml";
const SECTIONS_REBUILD_TOPICS = [
  "contact-added", "contact-removed", "contact-no-longer-dummy",
  "account-buddy-added", "account-buddy-removed",
  "account-added", "account-removed", "account-connected", "account-disconnected",
  "prpl-init", "chat-core-initialized",
];
const SECTIONS_MOVE_TOPICS = ["contact-signed-on", "contact-signed-off"];
let _sections = { on: false, names: {} };
let _sectionsListening = false;
let _sectionsTimer = null;
const _sectionsSheet = () => `data:text/css,${encodeURIComponent(_core?.sections?.SECTIONS_CSS ?? "")}`;

/** Thunderbird's main windows, where the chat list is. */
function sectionsWindows() {
  return [...Services.wm.getEnumerator("mail:3pane")].filter((w) => w.location?.href === SECTIONS_WINDOW_URL);
}

function sectionsSheet(win, on) {
  const utils = win.windowUtils;
  const uri = _sectionsSheet();
  safely(on ? "loading the chat sections' style" : "removing the chat sections' style", () => {
    if (on && !win.__omemoSectionsSheet) {
      utils.loadSheetUsingURIString(uri, utils.AUTHOR_SHEET);
      win.__omemoSectionsSheet = uri;
    } else if (!on && win.__omemoSectionsSheet) {
      utils.removeSheetUsingURIString(win.__omemoSectionsSheet, utils.AUTHOR_SHEET);
      delete win.__omemoSectionsSheet;
    }
  });
}

/** Opens the chat from the section's account when the contact is on more than one. */
function sectionsOpen(win, row, accountId) {
  const { IMServices } = ChromeUtils.importESModule(IM_SERVICES_URL);
  const contact = row.contact;
  const sections = _core.sections;
  const accountBuddy = sections.accountIdsOf(contact).size > 1 ? sections.accountBuddyOn(contact, accountId) : null;
  let prplConv = null;
  if (accountBuddy?.account?.connected) {
    prplConv = safely("opening the chat from that account", () => accountBuddy.createConversation()) ?? null;
  }
  prplConv ??= contact.createConversation();
  const uiConv = IMServices.conversations.getUIConversation(prplConv);
  if (uiConv.target !== prplConv) {
    uiConv.target = prplConv;
  }
  win.chatHandler.focusConversation(uiConv);
}

function sectionsApply(win) {
  safely("showing a section per account in the chat list", () => {
    const listbox = win.document?.getElementById("contactlistbox");
    if (!listbox || !_core?.sections) {
      return;
    }
    const sections = _core.sections;
    if (!_sections.on) {
      sections.removeSections(listbox);
      sectionsSheet(win, false);
      return;
    }
    const { IMServices } = ChromeUtils.importESModule(IM_SERVICES_URL);
    if (!IMServices.core.initialized) {
      return;
    }
    sectionsSheet(win, true);
    const accounts = IMServices.accounts.getAccounts().map((a) => ({
      id: a.id,
      label: sections.sectionLabel({ jid: a.protocol?.id === PRPL_XMPP ? a.normalizedName : "", name: a.name }, _sections.names),
    }));
    const plan = sections.planSections(accounts, IMServices.contacts.getContacts());
    sections.syncSections(listbox, plan, {
      createGroup: () => win.document.createXULElement("richlistitem", { is: "chat-group-richlistitem" }),
      onRow: (row, accountId) => {
        row.openConversation = () => safely("opening a chat", () => sectionsOpen(win, row, accountId));
      },
    });
  });
}

// Many notifications come at once when an account connects; one run after them.
function sectionsApplySoon() {
  const { setTimeout, clearTimeout } = ChromeUtils.importESModule(TIMER_URL);
  clearTimeout(_sectionsTimer);
  _sectionsTimer = setTimeout(() => sectionsWindows().forEach(sectionsApply), 300);
}

const _sectionsObserver = {
  observe(subject, topic) {
    if (SECTIONS_MOVE_TOPICS.includes(topic)) {
      safely("ordering a chat section", () => {
        for (const win of sectionsWindows()) {
          const listbox = win.document?.getElementById("contactlistbox");
          if (listbox) {
            _core.sections.repositionContact(listbox, subject);
          }
        }
      });
      return;
    }
    sectionsApplySoon();
  },
};

function sectionsListen(on) {
  if (on === _sectionsListening) {
    return;
  }
  _sectionsListening = on;
  safely(on ? "watching the chat list for its sections" : "no longer watching the chat list", () => {
    const { ExtensionSupport } = ChromeUtils.importESModule(EXTENSION_SUPPORT_URL);
    for (const topic of [...SECTIONS_REBUILD_TOPICS, ...SECTIONS_MOVE_TOPICS]) {
      if (on) {
        Services.obs.addObserver(_sectionsObserver, topic);
      } else {
        Services.obs.removeObserver(_sectionsObserver, topic);
      }
    }
    if (on) {
      ExtensionSupport.registerWindowListener(SECTIONS_LISTENER, {
        chromeURLs: [SECTIONS_WINDOW_URL],
        onLoadWindow: (win) => sectionsApply(win),
      });
    } else {
      ExtensionSupport.unregisterWindowListener(SECTIONS_LISTENER);
    }
  });
}

// "Verify Identity..." in the chat's Encryption Status menu (Thunderbird
// offers verification there only for OTR). It opens Thunderbird's own
// "They match / They don't match" window for the contact's next unverified
// device (src/omemo/bridge.js, startVerification). The same flow is on the
// contact's right-click menu through the account buddy hooks in bridge.js.
const VERIFY_LISTENER = "thunderbird-omemo-verify-identity";
const VERIFY_ITEM_CLASS = "omemo-verify-identity";
const VERIFY_DIALOG_URL = "chrome://messenger/content/chat/verify.xhtml";
let _verifyListening = false;

/** The XMPP conversation an Encryption Status menu belongs to. */
function verifyConversationOf(popup) {
  const info = popup.closest?.("chat-conversation-info");
  const target = info?.getSelectedPanel?.()?._conv?.target;
  return target?.wrappedJSObject ?? target ?? null;
}

function verifySay(conversation, text) {
  safely("writing in the chat", () => conversation?.writeMessage?.(conversation.name, `[OMEMO] ${text}`, { system: true, noLog: true }));
}

/** Opens Thunderbird's verify window for the chat's next unverified device. */
async function verifyOpen(win, conversation) {
  let v;
  try {
    v = await _bridge.verification(conversation);
  } catch (e) {
    verifySay(conversation, `Can't verify: ${e?.message ?? e}`);
    return;
  }
  safely("opening the verify window", () => {
    let settle;
    const completePromise = new Promise((resolve, reject) => {
      settle = { resolve, reject };
    });
    completePromise.then((matches) => v.handleResult(matches), () => v.cancel());
    // imISessionVerification, as Thunderbird's verify.xhtml reads it.
    const session = {
      challengeType: Ci.imISessionVerification.CHALLENGE_TEXT,
      challenge: v.challenge,
      challengeDescription: v.challengeDescription,
      subject: v.subject,
      completePromise,
      submitResponse(matches) {
        settle.resolve(Boolean(matches));
      },
      cancel() {
        settle.reject(new Error("cancelled"));
      },
      QueryInterface: ChromeUtils.generateQI(["imISessionVerification"]),
    };
    session.wrappedJSObject = session;
    win.openDialog(VERIFY_DIALOG_URL, "", "chrome,modal,titlebar,centerscreen", session);
  });
}

/** popupshowing: adds or updates our item in an Encryption Status menu. */
function verifyOnPopup(event) {
  const popup = event.target;
  if (!_bridge || !popup?.classList?.contains("encryption-menu-popup")) {
    return;
  }
  safely("updating the Verify Identity item", () => {
    const doc = popup.ownerDocument;
    let item = popup.querySelector(`.${VERIFY_ITEM_CLASS}`);
    if (!item) {
      item = doc.createXULElement("menuitem");
      item.classList.add(VERIFY_ITEM_CLASS);
      item.addEventListener("command", () => {
        if (_bridge && item._omemoConversation) {
          verifyOpen(doc.defaultView, item._omemoConversation);
        }
      });
      popup.appendChild(item);
    }
    const conversation = verifyConversationOf(popup);
    item._omemoConversation = conversation;
    item.hidden = true;
    item.disabled = false;
    item.setAttribute("label", "Verify Identity...");
    _bridge.verifyState(conversation).then((state) => {
      if (item._omemoConversation !== conversation) {
        return;
      }
      item.hidden = state === "none";
      if (state === "verified") {
        item.setAttribute("label", "Identity Verified");
        item.disabled = true;
      }
    }).catch((e) => diag(`ERROR: checking whether the chat can be verified: ${e?.message ?? e}`));
  });
}

function verifyListen(on) {
  if (on === _verifyListening) {
    return;
  }
  _verifyListening = on;
  safely(on ? "adding Verify Identity to the Encryption Status menu" : "taking Verify Identity out", () => {
    const { ExtensionSupport } = ChromeUtils.importESModule(EXTENSION_SUPPORT_URL);
    if (on) {
      ExtensionSupport.registerWindowListener(VERIFY_LISTENER, {
        chromeURLs: [SECTIONS_WINDOW_URL],
        onLoadWindow: (win) => win.addEventListener("popupshowing", verifyOnPopup, true),
      });
    } else {
      ExtensionSupport.unregisterWindowListener(VERIFY_LISTENER);
      for (const win of sectionsWindows()) {
        win.removeEventListener("popupshowing", verifyOnPopup, true);
        win.document.querySelectorAll(`.${VERIFY_ITEM_CLASS}`).forEach((item) => item.remove());
      }
    }
  });
}

// The generic stanza hook (watchStanzas, sendStanza, sendIq, addFeatures):
// for code built on this add-on, such as calling. Kept here so they apply
// whether they're set before or after install().
let _watchFilter = { iq: [], message: [] };
let _unwatch = null;
const _extraFeatures = [];
let _xmppBase = null;
let _Stanza = null;
let _timers = null;
const SEND_IQ_TIMEOUT_MS = 30000;

function fireAll(sinks, ...args) {
  for (const fire of sinks) {
    try {
      fire.async(...args);
    } catch {
      // a closed context; its unregister will follow
    }
  }
}

// Diagnostics: one line per notable event to the Browser Console
// (Ctrl+Shift+J), also forwarded to the add-on's own console (onDiagnostic).
// Only lengths, addresses and ids are logged, never message text. Lines from
// before the background listens are kept and replayed.
const _diagnosticBacklog = [];
const DIAGNOSTIC_BACKLOG_MAX = 100;

function diag(message) {
  console.log(`[omemo] ${message}`);
  _diagnosticBacklog.push(message);
  if (_diagnosticBacklog.length > DIAGNOSTIC_BACKLOG_MAX) {
    _diagnosticBacklog.shift();
  }
  fireAll(_diagnosticSinks, message);
}

// Run fn, logging instead of throwing (errors thrown from an Experiment
// reach the add-on only as a generic message).
function safely(what, fn) {
  try {
    return fn();
  } catch (e) {
    console.error(`[omemo] ${what} failed:`, e);
    diag(`ERROR: ${what} failed: ${e?.message ?? e}`);
    return undefined;
  }
}

// Thunderbird waits at shutdown until every key store is saved: writes are
// batched a moment after each change, and a lost ratchet change breaks the
// next message. IOUtils.profileBeforeChange is the shutdown phase meant for
// last writes (JSONFile uses it); AsyncShutdown's is the same phase.
let _saveBlocker = null;

function addSaveBlocker(bridge) {
  safely("registering the save at shutdown", () => {
    const client = (typeof IOUtils !== "undefined" && IOUtils.profileBeforeChange)
      || ChromeUtils.importESModule("resource://gre/modules/AsyncShutdown.sys.mjs").AsyncShutdown.profileBeforeChange;
    const condition = () => bridge.saveAll();
    client.addBlocker("OMEMO: saving the key stores", condition);
    _saveBlocker = { client, condition };
  });
}

function removeSaveBlocker(blocker) {
  if (blocker) {
    safely("removing the save at shutdown", () => blocker.client.removeBlocker(blocker.condition));
  }
}

function resourceHandler() {
  return Cc["@mozilla.org/network/protocol;1?name=resource"].getService(Ci.nsISubstitutingProtocolHandler);
}

// Thunderbird's own secure random generator, for when the module scope has
// no Web Crypto (it had it when checked on 2026-09-25). Newer builds have
// generateRandomBytesInto; older ones return an array from generateRandomBytes.
function xpcomRandomBytes(n) {
  const rng = Cc["@mozilla.org/security/random-generator;1"].getService(Ci.nsIRandomGenerator);
  if (typeof rng.generateRandomBytesInto === "function") {
    const out = new Uint8Array(n);
    rng.generateRandomBytesInto(out);
    return out;
  }
  return Uint8Array.from(rng.generateRandomBytes(n));
}

/** Loads the core and runs its self-test; returns it, or null on failure. */
function loadCore(extension) {
  return safely("loading the core", () => {
    _resourceName = `${RESOURCE_PREFIX}-${Date.now().toString(36)}`;
    resourceHandler().setSubstitution(_resourceName, extension.rootURI);
    const core = ChromeUtils.importESModule(`resource://${_resourceName}/dist/omemo-core.mjs`);
    if (core.CORE_VERSION !== extension.version) {
      throw new Error(`the core is version ${core.CORE_VERSION ?? "unknown"}, but the add-on is ${extension.version}; restart Thunderbird`);
    }
    if (!core.hasWebCrypto()) {
      core.setRandomSource(xpcomRandomBytes);
      diag("no Web Crypto in the core's scope; using Thunderbird's nsIRandomGenerator");
    }
    diag(core.selfTest());
    return core;
  }) ?? null;
}

/** XMPP accounts that are connected right now. */
function connectedXmppAccounts(xmppBase) {
  const { IMServices } = ChromeUtils.importESModule(IM_SERVICES_URL);
  return IMServices.accounts.getAccounts()
    .filter((a) => a.connected)
    .map((a) => a.prplAccount?.wrappedJSObject ?? a.prplAccount)
    .filter((p) => p && xmppBase.XMPPAccountPrototype.isPrototypeOf(p));
}

/** A stanza as XML text, for the add-on's own code. */
function stanzaToXml(stanza) {
  return _core.xml.serialize(_core.xmlnode.fromXmlNode(stanza));
}

/** Routes watched stanzas to onStanza (replacing any earlier watch). */
function applyWatch() {
  _unwatch?.();
  _unwatch = null;
  if (!_bridge || (!_watchFilter.iq.length && !_watchFilter.message.length)) {
    return;
  }
  _unwatch = _bridge.watchStanzas(_watchFilter, (account, stanza, kind) => {
    fireAll(_stanzaSinks, {
      account: _bridge.bareJidOf(account),
      kind,
      xml: stanzaToXml(stanza),
    });
  });
}

/** The connected XMPP account with this bare JID, and the stanza for the XML. */
function accountAndStanza(jid, xml) {
  if (!_bridge) {
    throw new Error("OMEMO isn't installed yet.");
  }
  const wanted = String(jid).toLowerCase();
  const account = connectedXmppAccounts(_xmppBase).find((a) => _bridge.bareJidOf(a) === wanted);
  if (!account) {
    throw new Error(`No connected XMPP account ${jid}.`);
  }
  return { account, stanza: _core.xmlnode.toXmlNode(_core.xml.parseXml(xml), _Stanza) };
}

this.omemoXmpp = class extends ExtensionCommon.ExtensionAPI {
  getAPI(context) {
    const { EventManager } = ExtensionCommon;
    const event = (name, sinks, replay = []) => new EventManager({
      context,
      name: `omemoXmpp.${name}`,
      register(fire) {
        for (const line of replay) {
          fire.async(line);
        }
        sinks.add(fire);
        return () => sinks.delete(fire);
      },
    }).api();

    return {
      omemoXmpp: {
        async install() {
          if (_bridge) {
            return;
          }
          _core ??= loadCore(context.extension);
          if (!_core) {
            throw new Error("[omemo] The core didn't load; see the [omemo] ERROR line.");
          }
          const loaded = safely("loading Thunderbird's XMPP modules", () => {
            const xmppBase = ChromeUtils.importESModule(XMPP_BASE_URL);
            const { Stanza, SupportedFeatures } = ChromeUtils.importESModule(XMPP_XML_URL);
            const { setTimeout, clearTimeout } = ChromeUtils.importESModule(TIMER_URL);
            diag(`loaded ${XMPP_BASE_URL}; exports: ${Object.keys(xmppBase).join(", ")}`);
            return { xmppBase, Stanza, SupportedFeatures, setTimeout, clearTimeout };
          });
          if (!loaded) {
            throw new Error("[omemo] Thunderbird's XMPP modules didn't load; see the [omemo] ERROR line.");
          }
          const { xmppBase, Stanza, SupportedFeatures, setTimeout, clearTimeout } = loaded;
          _xmppBase = xmppBase;
          _Stanza = Stanza;
          _timers = { setTimeout, clearTimeout };
          _bridge = safely("installing the hooks", () => _core.bridge.installBridge({
            xmppBase,
            Stanza,
            SupportedFeatures,
            setTimer: setTimeout,
            clearTimer: clearTimeout,
            appName: (typeof Services !== "undefined" && Services.appinfo?.name) || "Thunderbird",
            fileAccessFor: (jid) => _core.persist.geckoFileAccess(jid),
            connectedAccounts: () => connectedXmppAccounts(xmppBase),
            log: diag,
            onOutgoing: (conversationId, text) => fireAll(_outgoingSinks, conversationId, text),
            onIncomingEncrypted: (from, payload) => fireAll(_incomingSinks, from, payload),
            mode: _settings.mode,
            onShowPage: (section) => fireAll(_pageSinks, section),
            encryptionStates: {
              NOT_SUPPORTED: Ci.prplIConversation.ENCRYPTION_NOT_SUPPORTED,
              AVAILABLE: Ci.prplIConversation.ENCRYPTION_AVAILABLE,
              ENABLED: Ci.prplIConversation.ENCRYPTION_ENABLED,
              TRUSTED: Ci.prplIConversation.ENCRYPTION_TRUSTED,
            },
          })) ?? null;
          if (!_bridge) {
            throw new Error("[omemo] The hooks didn't install; see the [omemo] ERROR line.");
          }
          addSaveBlocker(_bridge);
          verifyListen(true);
          safely("adding requested disco features", () => _bridge.addFeatures(_extraFeatures));
          safely("watching requested stanzas", applyWatch);
          safely("registering the /omemo command", () => {
            const { IMServices } = ChromeUtils.importESModule(IM_SERVICES_URL);
            IMServices.cmd.registerCommand({
              name: "omemo",
              get helpString() {
                return "omemo [on|off|default|status|help|qr|verify|trust|distrust|reset|remove]: OMEMO encryption for this chat. /omemo help opens the instructions for each command. Without a word, shows the status, devices and fingerprints.";
              },
              usageContext: IMServices.cmd.COMMAND_CONTEXT.IM,
              priority: IMServices.cmd.COMMAND_PRIORITY.PRPL,
              run(aMsg, aConv) {
                const conversation = aConv?.wrappedJSObject ?? aConv;
                return safely("running /omemo", () => _bridge?.runCommand(conversation?.target ?? conversation, aMsg)) ?? false;
              },
            }, PRPL_XMPP);
            _commandRegistered = true;
          });
        },

        async getOwnDevices() {
          return safely("listing this Thunderbird's devices", () => _bridge?.ownDevices()) ?? [];
        },

        async setSettings(settings) {
          _settings = { mode: settings?.mode ?? "manual" };
          safely("applying the encryption setting", () => _bridge?.updateSettings(_settings));
        },

        async addFeatures(features) {
          const list = (features ?? []).filter((f) => typeof f === "string");
          _extraFeatures.push(...list);
          safely("adding disco features", () => _bridge?.addFeatures(list));
        },

        async addHintCommand(command) {
          const { name, help, message } = command ?? {};
          if (!name || _hintCommands.has(name)) {
            return;
          }
          safely(`registering the /${name} command`, () => {
            const { IMServices } = ChromeUtils.importESModule(IM_SERVICES_URL);
            IMServices.cmd.registerCommand({
              name,
              get helpString() {
                return help ?? "";
              },
              usageContext: IMServices.cmd.COMMAND_CONTEXT.IM,
              priority: IMServices.cmd.COMMAND_PRIORITY.PRPL,
              run(aMsg, aConv) {
                // The way /omemo answers: a system message written on the
                // XMPP conversation (only the UI conversation has
                // systemMessage(), and commands may get either).
                const wrapped = aConv?.wrappedJSObject ?? aConv;
                const conv = wrapped?.target ?? wrapped;
                safely(`running /${name}`, () => {
                  if (typeof conv?.writeMessage === "function") {
                    conv.writeMessage(conv.name, message ?? "", { system: true, noLog: true });
                  } else {
                    wrapped?.systemMessage?.(message ?? "");
                  }
                });
                return true;
              },
            }, PRPL_XMPP);
            _hintCommands.add(name);
          });
        },

        async watchStanzas(filter) {
          _watchFilter = { iq: [...(filter?.iq ?? [])], message: [...(filter?.message ?? [])] };
          safely("watching stanzas", applyWatch);
        },

        async getAccounts() {
          if (!_bridge) {
            return [];
          }
          return safely("listing connected accounts", () => connectedXmppAccounts(_xmppBase).map((a) => ({
            jid: _bridge.bareJidOf(a),
            fullJid: String(a._connection?._jid?.jid ?? ""),
          }))) ?? [];
        },

        async chatNames(request) {
          if (!_bridge) {
            throw new Error("OMEMO isn't installed yet.");
          }
          return safely("naming chat contacts", () => _core.contacts.chatNames({
            accounts: connectedXmppAccounts(_xmppBase),
            jidOf: (a) => _bridge.bareJidOf(a),
            cards: request?.cards ?? [],
            modes: request?.modes ?? {},
            written: request?.written ?? {},
            apply: Boolean(request?.apply),
            log: diag,
          })) ?? null;
        },

        async chatGroups(request) {
          if (!_bridge) {
            throw new Error("OMEMO isn't installed yet.");
          }
          const { IMServices } = ChromeUtils.importESModule(IM_SERVICES_URL);
          return safely("grouping chat contacts", () => _core.groups.chatGroups({
            accounts: connectedXmppAccounts(_xmppBase),
            jidOf: (a) => _bridge.bareJidOf(a),
            groups: request?.groups ?? {},
            applied: request?.applied ?? {},
            tags: IMServices.tags,
            moved: (accountBuddy, oldTag, newTag) => IMServices.contacts.accountBuddyMoved(accountBuddy, oldTag, newTag),
            log: diag,
          })) ?? null;
        },

        async chatSections(settings) {
          _core ??= loadCore(context.extension);
          if (!_core) {
            throw new Error("[omemo] The core didn't load; see the [omemo] ERROR line.");
          }
          _sections = { on: Boolean(settings?.on), names: { ...settings?.names } };
          if (_sections.on) {
            sectionsListen(true);
            sectionsWindows().forEach(sectionsApply);
          } else {
            sectionsWindows().forEach(sectionsApply);
            sectionsListen(false);
          }
          return _sections.on;
        },

        async sendStanza(jid, xml) {
          const { account, stanza } = accountAndStanza(jid, xml);
          account.sendStanza(stanza);
        },

        async sendIq(jid, xml, timeoutMs) {
          const { account, stanza } = accountAndStanza(jid, xml);
          const wait = timeoutMs ?? SEND_IQ_TIMEOUT_MS;
          return new Promise((resolve, reject) => {
            let done = false;
            const timer = _timers.setTimeout(() => {
              if (!done) {
                done = true;
                reject(new Error(`No reply within ${wait / 1000} s.`));
              }
            }, wait);
            try {
              account.sendStanza(stanza, (reply) => {
                if (!done) {
                  done = true;
                  _timers.clearTimeout(timer);
                  resolve(stanzaToXml(reply));
                }
                return true;
              });
            } catch (e) {
              done = true;
              _timers.clearTimeout(timer);
              reject(e);
            }
          });
        },

        async uninstall() {
          _unwatch = null;
          const bridge = _bridge;
          const blocker = _saveBlocker;
          _bridge = null;
          _saveBlocker = null;
          try {
            await bridge?.uninstall();
          } finally {
            removeSaveBlocker(blocker);
          }
        },

        onOutgoingPlaintext: event("onOutgoingPlaintext", _outgoingSinks),
        onDiagnostic: event("onDiagnostic", _diagnosticSinks, _diagnosticBacklog),
        onIncomingEncrypted: event("onIncomingEncrypted", _incomingSinks),
        onShowPage: event("onShowPage", _pageSinks),
        onStanza: event("onStanza", _stanzaSinks),
        onAccountConnected: new EventManager({
          context,
          name: "omemoXmpp.onAccountConnected",
          register(fire) {
            _connectedSinks.add(fire);
            observeConnects(true);
            return () => {
              _connectedSinks.delete(fire);
              observeConnects(_connectedSinks.size > 0);
            };
          },
        }).api(),
        onChatContactsChanged: new EventManager({
          context,
          name: "omemoXmpp.onChatContactsChanged",
          register(fire) {
            _groupSinks.add(fire);
            observeGroups(true);
            return () => {
              _groupSinks.delete(fire);
              observeGroups(_groupSinks.size > 0);
            };
          },
        }).api(),
      },
    };
  }

  onShutdown(isAppShutdown) {
    // Thunderbird's own Online and Offline contacts come back.
    if (!isAppShutdown) {
      _sections = { on: false, names: {} };
      safely("taking the chat sections out", () => sectionsWindows().forEach(sectionsApply));
    }
    sectionsListen(false);
    verifyListen(false);
    safely("stopping the chat sections' timer", () => ChromeUtils.importESModule(TIMER_URL).clearTimeout(_sectionsTimer));
    _connectedSinks.clear();
    observeConnects(false);
    _groupSinks.clear();
    observeGroups(false);
    for (const name of _hintCommands) {
      safely(`unregistering the /${name} command`, () => {
        ChromeUtils.importESModule(IM_SERVICES_URL).IMServices.cmd.unregisterCommand(name, PRPL_XMPP);
      });
    }
    _hintCommands.clear();
    if (_commandRegistered) {
      _commandRegistered = false;
      safely("unregistering the /omemo command", () => {
        ChromeUtils.importESModule(IM_SERVICES_URL).IMServices.cmd.unregisterCommand("omemo", PRPL_XMPP);
      });
    }
    _unwatch = null;
    const bridge = _bridge;
    const blocker = _saveBlocker;
    _bridge = null;
    _saveBlocker = null;
    // Restores Thunderbird's functions at once; the key stores finish saving
    // in the background. The shutdown blocker stays until they have, so
    // quitting meanwhile still waits for them; at app shutdown it's what
    // Thunderbird is waiting on, so it stays.
    bridge?.uninstall()
      .catch((e) => console.error("[omemo] uninstall failed:", e))
      .finally(() => {
        if (!isAppShutdown) {
          removeSaveBlocker(blocker);
        }
      });
    if (_resourceName) {
      const name = _resourceName;
      _resourceName = null;
      _core = null;
      safely("unregistering the resource:// name", () => resourceHandler().setSubstitution(name, null));
    }
  }
};
