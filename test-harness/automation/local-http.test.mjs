import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { localHttpOrigin, setLocalHttpAutofill } from "../../src/local-http.js";
import { ApplePasswords, State } from "../../src/protocol.js";

const router = "http://192.168.1.1:8080";
const login = { username: "alice" };
const password = { ...login, password: "test-password" };
const preferences = {};
const fills = [];
let readPassword;
let activeTab;
let onMessage;

const event = { addListener() {} };
globalThis.chrome = {
  alarms: { create() {}, onAlarm: event },
  runtime: {
    id: "extension",
    onInstalled: event,
    onStartup: event,
    onMessage: { addListener(listener) { onMessage = listener; } },
  },
  storage: {
    local: {
      async get(key) { return { [key]: preferences[key] }; },
      async set(values) { Object.assign(preferences, values); },
      async remove(key) { delete preferences[key]; },
    },
  },
  tabs: {
    async query() { return [activeTab]; },
    async sendMessage(tabId, message, options) {
      fills.push({ tabId, message, options });
      return { filled: true };
    },
  },
};

Object.defineProperty(ApplePasswords.prototype, "ready", { get: () => true });
ApplePasswords.prototype.connect = async function () { this.state = State.Unlocked; };
ApplePasswords.prototype.getLoginNamesForURL = async () => [login];
ApplePasswords.prototype.getPasswordForLoginName = (_, url) => readPassword(url);
await import("../../src/background.js");

const popup = { id: chrome.runtime.id };

function message(type, sender = popup, body = {}) {
  return new Promise((resolve) => onMessage({ type, ...body }, sender, resolve));
}

function frame(url = activeTab.url, tabUrl = activeTab.url) {
  return { ...popup, tab: { ...activeTab, url: tabUrl }, url, frameId: 2, documentId: "login-document" };
}

function fillFromPopup() {
  return message("fillOnPage", popup, { tabId: activeTab.id, url: activeTab.url, loginName: login });
}

beforeEach(async () => {
  activeTab = { id: (activeTab?.id ?? 0) + 1, url: `${router}/login` };
  readPassword = async () => password;
  fills.length = 0;
  for (const key of Object.keys(preferences)) delete preferences[key];
  await message("clearCache");
});

test("classifies private addresses and .local names by parsed host and HTTP scheme", () => {
  for (const origin of [router, "http://10.0.0.2", "http://172.16.0.1", "http://172.31.0.1",
    "http://[fd12::1]:8123", "http://nas.local", "http://nas.local.:8000"]) {
    assert.equal(localHttpOrigin(`${origin}/login`), origin);
  }
  for (const url of ["http://172.15.0.1", "http://172.32.0.1", "http://192.169.1.1", "http://[2001:db8::1]",
    "http://localhost", "http://nas.local.example.com", "http://nas.local@public.example", "https://nas.local",
    "ftp://nas.local", "data:text/plain,hello", undefined]) {
    assert.equal(localHttpOrigin(url), null);
  }
});

test("offers and fills from the page and popup only after the local site is enabled", async () => {
  assert.equal((await message("inlineLogins", frame())).ok, false);
  assert.equal((await message("inlineFill", frame(), { loginName: login })).ok, false);
  assert.equal((await message("getLogins")).ok, false);
  assert.equal((await fillFromPopup()).ok, false);
  assert.equal(fills.length, 0);

  await setLocalHttpAutofill(router, true);
  assert.deepEqual((await message("inlineLogins", frame())).logins, [login]);
  assert.deepEqual((await message("getLogins")).logins, [login]);
  assert.equal((await message("inlineFill", frame(), { loginName: login })).filled, true);
  assert.equal(fills[0].message.expectedOrigin, router);
  assert.equal(fills[0].message.requireSameOriginTop, true);
  assert.deepEqual(fills[0].options, { documentId: "login-document" });
  assert.equal((await fillFromPopup()).filled, true);
  assert.equal((await message("refreshAndRefill")).refilled, true);

  await setLocalHttpAutofill(router, false);
  assert.equal((await message("refreshAndRefill")).refilled, false);
  assert.equal((await fillFromPopup()).ok, false);
  assert.equal(fills.length, 3);
});

test("an opt-in covers only its port and same-origin frames", async () => {
  await setLocalHttpAutofill(router, true);
  const differentPort = "http://192.168.1.1:8081";
  assert.equal((await message("inlineLogins", frame(activeTab.url, differentPort))).ok, false);
  assert.equal((await message("inlineFill", frame(differentPort, differentPort), { loginName: login })).ok, false);
  assert.equal((await message("inlineFill", frame(activeTab.url, "https://public.example"), { loginName: login })).ok, false);
  assert.equal((await message("inlineFill", frame("http://router.local"), { loginName: login })).ok, false);
  assert.equal(fills.length, 0);
});

test("revoking the exception during a password lookup prevents delivery", async () => {
  await setLocalHttpAutofill(router, true);
  readPassword = async () => {
    await setLocalHttpAutofill(router, false);
    return password;
  };
  assert.equal((await fillFromPopup()).filled, false);
  assert.equal(fills.length, 0);
});

test("HTTPS and development origins can still fill while public HTTP stays blocked", async () => {
  for (const origin of ["https://public.example", "http://localhost:80", "http://127.0.0.1:8000", "http://dev.test"]) {
    activeTab.url = `${origin}/login`;
    assert.equal((await fillFromPopup()).filled, true);
  }
  activeTab.url = "http://public.example/login";
  assert.equal((await message("refreshAndRefill")).refilled, false);
  assert.equal((await fillFromPopup()).ok, false);
  assert.equal(fills.length, 4);
});
