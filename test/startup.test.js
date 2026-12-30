/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Starting the add-on (src/background.js): when the Experiment can't be
 * installed, the options page opens with a warning that chats aren't
 * encrypted, and the warning goes once a start works.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const event = () => ({ addListener() {} });

/** Runs the background script as Thunderbird does; `install` is the Experiment's. */
async function start({ install, store = {}, tabsCreate } = {}) {
  const tabs = [];
  const commands = [];
  let optionsPages = 0;
  const browser = {
    omemoXmpp: {
      onDiagnostic: event(),
      onShowPage: event(),
      onAccountConnected: event(),
      onChatContactsChanged: event(),
      setSettings: async () => {},
      install,
      addHintCommand: async (command) => commands.push(command.name),
      chatSections: async () => true,
      chatNames: async () => null,
      chatGroups: async () => null,
    },
    storage: {
      onChanged: event(),
      local: {
        get: async (keys) => Object.fromEntries([].concat(keys).filter((k) => k in store).map((k) => [k, store[k]])),
        set: async (values) => {
          Object.assign(store, structuredClone(values));
        },
      },
    },
    contacts: { onCreated: event(), onUpdated: event(), onDeleted: event() },
    addressBooks: { list: async () => [] },
    runtime: {
      onMessage: event(),
      onMessageExternal: event(),
      getManifest: () => ({ name: "OMEMO for Thunderbird", version: "9.9.9", experiment_apis: { omemoXmpp: {} } }),
      getURL: (path) => `moz-extension://omemo/${path}`,
      openOptionsPage: async () => {
        optionsPages++;
      },
    },
    tabs: { create: tabsCreate ?? (async ({ url }) => tabs.push(url)) },
  };
  const unhandled = [];
  const onUnhandled = (e) => unhandled.push(String(e?.message ?? e));
  process.on("unhandledRejection", onUnhandled);
  const context = vm.createContext({ browser, console: { log() {} }, setTimeout() {}, clearTimeout() {}, structuredClone });
  vm.runInContext(read("src/pro.js"), context);
  vm.runInContext(read("src/background.js"), context);
  await new Promise((r) => setTimeout(r, 20));
  process.off("unhandledRejection", onUnhandled);
  return { tabs, commands, store, unhandled, optionsPages };
}

const OPTIONS = "moz-extension://omemo/src/options/options.html#settings";

test("when the add-on can't start, the options page opens with the reason", async () => {
  const { tabs, store, unhandled, commands } = await start({ install: async () => {
    throw new Error("missing _disconnect");
  } });
  assert.deepEqual(unhandled, []);
  assert.deepEqual(tabs, [OPTIONS]);
  assert.deepEqual({ ...store.startProblem }, { version: "9.9.9", reason: "missing _disconnect" });
  assert.deepEqual(commands, []);
});

test("when no tab can be opened yet, Thunderbird's own options page is used", async () => {
  const { optionsPages, unhandled } = await start({
    install: async () => {
      throw new Error("missing _disconnect");
    },
    tabsCreate: async () => {
      throw new Error("no window");
    },
  });
  assert.deepEqual(unhandled, []);
  assert.equal(optionsPages, 1);
});

test("a start that works opens nothing and clears an earlier warning", async () => {
  const { tabs, store, optionsPages, commands } = await start({ install: async () => {}, store: { startProblem: { version: "9.9.8", reason: "x" } } });
  assert.deepEqual(tabs, []);
  assert.equal(optionsPages, 0);
  assert.equal(store.startProblem, null);
  assert.deepEqual(commands, ["call"]);
});

test("the options page has the warning, hidden until the background script reports a problem", () => {
  const page = read("src/options/options.html");
  assert.match(page, /<aside class="problem" id="start-problem" role="alert" hidden>/);
  assert.match(page, /Your chats are NOT encrypted/);
  assert.match(page, /\.problem\[hidden\]/);
  assert.match(read("src/options/options.js"), /startProblem/);
});
