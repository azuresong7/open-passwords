// ported from au2001/icloud-passwords-firefox (Apache-2.0), see NOTICE

import { SRPSession, SecretSessionVersion, MSGType } from "./srp.js";
import {
  bytesToBase64,
  base64ToBytes,
  bytesToUtf8,
  bigIntToBytes,
  bytesToBigInt,
  constantTimeEqual,
  QueryStatus,
  queryStatusError,
} from "./crypto.js";

const NATIVE_HOST = "com.apple.passwordmanager";
const BROWSER_NAME = "Chrome";
const VERSION = "1.0";
// past this we re-prompt instead of verifying against a code the user lost track of
const CHALLENGE_TTL_MS = 3 * 60_000;
const AUTH_RESPONSE_TIMEOUT_MS = 10_000;

// callers show "new code" wording for this, retyping the old code can never work
function challengeError(message) {
  const e = new Error(message);
  e.code = "challenge_reissued";
  return e;
}

// numbering matches the helper's own ExtensionCommand enum (and apple's extension)
export const Command = {
  END: 0,
  HANDSHAKE: 2,
  SET_ICON_AND_TITLE: 3,
  GET_LOGIN_NAMES_FOR_URL: 4,
  GET_PASSWORD_FOR_LOGIN_NAME: 5,
  SET_PASSWORD_FOR_LOGIN_NAME_URL: 6,
  NEW_ACCOUNT_FOR_URL: 7,
  TAB_EVENT: 8,
  PASSWORDS_DISABLED: 9,
  RELOGIN_NEEDED: 10,
  LAUNCH_PASSWORDS_APP: 13, // also carries "new password sheet" and "set up TOTP" variants
  GET_CAPABILITIES: 14,
  ONE_TIME_CODE_AVAILABLE: 15, // helper -> us, unsolicited: a code just arrived (Messages)
  GET_ONE_TIME_CODES: 16,
  DID_FILL_ONE_TIME_CODE: 17, // read the current TOTP value right before filling it
  SET_UP_TOTP_GENERATOR: 18, // status reply to the set-up-TOTP variant of cmd 13
  OPEN_URL_IN_SAFARI: 1984,
};

const QueryId = {
  [4]: "CmdGetLoginNames4URL",
  [5]: "CmdGetPassword4LoginName",
  [16]: "CmdGetOneTimeCodes",
  [17]: "CmdDidFillOneTimeCode",
};

const Action = { UPDATE: 1, SEARCH: 2, ADD_NEW: 3, MAYBE_ADD: 4, GHOST_SEARCH: 5 };

export const State = {
  Disconnected: "disconnected",
  NeedsPin: "needs_pin",
  Unlocked: "unlocked",
  NoHelper: "no_helper",
};

function jsonToBase64(obj) {
  return bytesToBase64(new TextEncoder().encode(JSON.stringify(obj)));
}

// totp entries can arrive without a code, the value is read at fill time
function normalizeOtpEntries(entries) {
  return (Array.isArray(entries) ? entries : [])
    .map((e) => ({
      source: String(e.source || ""),
      username: e.username || "",
      domain: e.domain || "",
      code: e.code != null ? String(e.code) : "",
    }))
    .filter((e) => e.code || e.source === "totp");
}

function matchesHost(site, hostname) {
  if (typeof site !== "string" || !site) return false;
  try {
    const domain = new URL(site.includes("://") ? site : `https://${site}`).hostname.toLowerCase();
    return hostname === domain || hostname.endsWith(`.${domain}`);
  } catch (_) {
    return false;
  }
}

export class ApplePasswords {
  constructor() {
    this.port = undefined;
    this.session = undefined;
    this.capabilities = undefined;
    this.state = State.Disconnected;
    this._waiters = new Map();
    this._onState = () => {};
    this._onOneTimeCode = () => {};
    this._challengeAt = 0;
    this._challengeGen = 0;
    this._challengePending = undefined;
    this._lock = Promise.resolve();
    this._lookupLock = Promise.resolve();
    this._authController = undefined;
  }

  _withLock(fn, lookup = false) {
    const key = lookup ? "_lookupLock" : "_lock";
    const run = this[key].then(fn, fn);
    this[key] = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  _withAuthLock(fn) {
    const controller = new AbortController();
    this._authController?.abort(new Error("authentication superseded"));
    this._authController = controller;
    return this._withLock(() => fn(controller.signal)).finally(() => {
      if (this._authController === controller) this._authController = undefined;
    });
  }

  onStateChange(fn) {
    this._onState = fn;
  }

  onOneTimeCodeAvailable(fn) {
    this._onOneTimeCode = fn;
  }

  // default false so an older helper hides the feature instead of getting a command it cant handle
  get canFillOneTimeCodes() {
    return this.capabilities?.canFillOneTimeCodes === true;
  }
  get canOpenPasswordsAppToNewPasswordSheet() {
    return this.capabilities?.canOpenPasswordsAppToNewPasswordSheet === true;
  }
  get canSetUpTotp() {
    return this.capabilities?.scanForOTPURI === true;
  }
  get canSaveAccountWithEmptyUserName() {
    return this.capabilities?.canSaveAccountWithEmptyUserName === true;
  }

  _setState(s) {
    if (this.state === s) return;
    this.state = s;
    try {
      this._onState(s);
    } catch (_) {}
  }

  get ready() {
    return (
      this.port !== undefined &&
      this.session !== undefined &&
      this.session.sharedKey !== undefined &&
      this.state === State.Unlocked
    );
  }

  _send(cmd, body = {}, timeoutMs = 5000, accept, signal) {
    if (!this.port) throw new Error("connection closed");
    signal?.throwIfAborted();
    // a second request on the same cmd would steal the first one's reply
    if (this._waiters.has(cmd)) return Promise.reject(new Error("another request is already in flight"));
    return new Promise((resolve, reject) => {
      const cleanup = () => {
        if (entry.timer) clearTimeout(entry.timer);
        if (this._waiters.get(cmd) === entry) this._waiters.delete(cmd);
        signal?.removeEventListener("abort", onAbort);
      };
      const entry = {
        resolve: (message) => { cleanup(); resolve(message); },
        reject: (error) => { cleanup(); reject(error); },
        timer: null,
        accept,
      };
      const onAbort = () => entry.reject(signal.reason);
      entry.timer =
        timeoutMs == null
          ? null
          : setTimeout(() => entry.reject(new Error("timeout waiting for response")), timeoutMs);
      this._waiters.set(cmd, entry);
      signal?.addEventListener("abort", onAbort, { once: true });
      try {
        this.port.postMessage({ cmd, ...body });
      } catch (e) {
        entry.reject(e);
      }
    });
  }

  _rejectWaiters(error) {
    const waiters = [...this._waiters.values()];
    this._waiters.clear();
    for (const waiter of waiters) {
      waiter.reject(error);
    }
  }

  async _dispatch(message) {
    const w = this._waiters.get(message.cmd);
    if (w) {
      try {
        if (w.accept && !(await w.accept(message))) return;
      } catch (error) {
        if (this._waiters.get(message.cmd) !== w) return;
        w.reject(error);
        return;
      }
      if (this._waiters.get(message.cmd) !== w) return;
      w.resolve(message);
    }
    if (message.cmd === Command.PASSWORDS_DISABLED || message.cmd === Command.RELOGIN_NEEDED) {
      this._rejectWaiters(new Error("session locked"));
      this.session = new SRPSession(this.capabilities?.shouldUseBase64);
      this._challengeAt = 0;
      this._setState(State.NeedsPin);
    }
    if (message.cmd === Command.ONE_TIME_CODE_AVAILABLE && !w) {
      try {
        this._onOneTimeCode();
      } catch (_) {}
    }
  }

  // never resets an unlocked session, apple's extension re-pairs on every connect
  async connect() {
    if (this.port) return;
    return new Promise((resolve, reject) => {
      let port;
      try {
        port = chrome.runtime.connectNative(NATIVE_HOST);
      } catch (e) {
        this._setState(State.NoHelper);
        return reject(e);
      }
      this.port = port;

      port.onMessage.addListener((msg) => {
        if (this.port === port) this._dispatch(msg);
      });
      port.onDisconnect.addListener(() => {
        if (this.port !== port) return;
        const err = chrome.runtime.lastError?.message;
        this.port = undefined;
        this.session = undefined;
        this._rejectWaiters(new Error(err || "connection closed"));
        if (err && /not found|forbidden|host/i.test(err)) this._setState(State.NoHelper);
        else this._setState(State.Disconnected);
      });

      this._send(Command.GET_CAPABILITIES)
        .then((reply) => {
          if (this.port !== port) throw new Error("connection closed");
          this.capabilities = reply.capabilities ?? {};
          // helper negotiates the version per handshake via PROTO, so only reject an explicit non-RFC demand
          if (
            this.capabilities.secretSessionVersion !== undefined &&
            this.capabilities.secretSessionVersion !== SecretSessionVersion.SRPWithRFCVerification
          ) {
            return reject(new Error("unsupported capabilities (expected SRP RFC verification)"));
          }
          this.session = new SRPSession(this.capabilities.shouldUseBase64);
          this._setState(State.NeedsPin);
          resolve();
        })
        .catch(reject);
    });
  }

  // the code on the Mac only belongs to the newest challenge
  get hasChallenge() {
    return (
      this.state === State.NeedsPin &&
      this.session !== undefined &&
      this.session.serverPublicKey !== undefined &&
      this.session.salt !== undefined &&
      Date.now() - this._challengeAt < CHALLENGE_TTL_MS
    );
  }

  // ifNeeded keeps a live prompt, a second code on screen invalidates the one the user is reading
  requestChallenge({ ifNeeded = false } = {}) {
    if (!this.session) return Promise.reject(new Error("not connected"));
    if (ifNeeded && (this.hasChallenge || this.state === State.Unlocked)) return Promise.resolve(false);
    // two prompts would race and only the last code works
    if (this._challengePending) return this._challengePending;
    const p = this._withLock(() => this._issueChallenge());
    this._challengePending = p;
    const clear = () => {
      if (this._challengePending === p) this._challengePending = undefined;
    };
    p.then(clear, clear);
    return p;
  }

  async _issueChallenge() {
    this.session.serverPublicKey = undefined;
    this.session.salt = undefined;
    this.session.sharedKey = undefined;
    this._challengeGen++;

    const reply = await this._send(Command.HANDSHAKE, {
      msg: {
        QID: "m0",
        PAKE: jsonToBase64({
          TID: this.session.username,
          MSG: MSGType.ClientKeyExchange,
          A: this.session.serialize(this.session.clientPublicKeyBytes),
          VER: VERSION,
          PROTO: [SecretSessionVersion.SRPWithRFCVerification],
        }),
        HSTBRSR: BROWSER_NAME,
      },
    });

    const pake = JSON.parse(bytesToUtf8(base64ToBytes(reply.payload.PAKE)));
    if (pake.TID !== this.session.username) throw new Error("challenge for another session");
    if (pake.ErrCode !== undefined) throw new Error(`server hello error ${pake.ErrCode}`);
    if (pake.MSG.toString() !== MSGType.ServerKeyExchange.toString()) throw new Error("unexpected server message");
    if (pake.PROTO !== SecretSessionVersion.SRPWithRFCVerification) throw new Error("unsupported protocol");

    const B = bytesToBigInt(this.session.deserialize(pake.B));
    const s = this.session.deserialize(pake.s);
    this.session.setServerPublicKey(B, s);
    this._challengeAt = Date.now();
    this._setState(State.NeedsPin);
    return true;
  }

  // a PIN only matches the challenge it was shown for, so re-issue and ask for the new code
  async verifyPin(pin) {
    if (!this.session) throw new Error("not connected");
    if (!this.hasChallenge) {
      await this.requestChallenge();
      throw challengeError("Enter the new code your Mac is showing now");
    }
    const gen = this._challengeGen;
    return this._withLock(async () => {
      // re-issued while queued, typed code is for the old prompt
      if (gen !== this._challengeGen) throw challengeError("Enter the new code your Mac is showing now");
      try {
        await this.session.setSharedKey(pin);
        const m = await this.session.computeM();

        const reply = await this._send(Command.HANDSHAKE, {
          msg: {
            QID: "m2",
            PAKE: jsonToBase64({
              TID: this.session.username,
              MSG: MSGType.ClientVerification,
              M: this.session.serialize(m, false),
            }),
          },
        });

        const pake = JSON.parse(bytesToUtf8(base64ToBytes(reply.payload.PAKE)));
        if (pake.TID !== this.session.username) throw new Error("verification for another session");
        if (pake.MSG.toString() !== MSGType.ServerVerification.toString()) throw new Error("unexpected server message");
        if (pake.ErrCode === 1) throw new Error("Incorrect code");
        if (pake.ErrCode !== 0 && pake.ErrCode !== undefined) throw new Error(`verification error ${pake.ErrCode}`);

        const hamk = await this.session.computeHMAC(m);
        if (!constantTimeEqual(this.session.deserialize(pake.HAMK), hamk))
          throw new Error("server HAMK mismatch");

        this._setState(State.Unlocked);
      } catch (e) {
        // helper burns the challenge on a failed verify, drop it so the next attempt gets a fresh prompt
        if (this.session) {
          this.session.sharedKey = undefined;
          this.session.serverPublicKey = undefined;
          this.session.salt = undefined;
        }
        this._challengeAt = 0;
        throw e;
      }
    });
  }

  async _encryptedQuery(cmd, tabId, hostname, payloadBody, timeoutMs, frameId = 0, expectedDomain, signal) {
    signal?.throwIfAborted();
    if (!this.ready) throw new Error("not unlocked");
    const session = this.session;
    const sdata = session.serialize(await session.encrypt(payloadBody));
    signal?.throwIfAborted();
    if (this.session !== session || !this.ready) throw new Error("session changed");
    const body = {
      tabId,
      frameId,
      payload: { QID: QueryId[cmd], SMSG: JSON.stringify({ TID: session.username, SDATA: sdata }) },
    };
    // one-time-code queries carry their URLs inside the encrypted body
    if (hostname != null) body.url = hostname;
    let response;
    await this._send(cmd, body, timeoutMs, async (reply) => {
      if (reply.tabId != null && reply.tabId !== tabId) return false;
      if (reply.frameId != null && reply.frameId !== frameId) return false;
      if (hostname != null && reply.url != null && reply.url !== hostname) return false;
      let smsg = reply.payload.SMSG;
      if (typeof smsg === "string") smsg = JSON.parse(smsg);
      if (smsg.TID !== session.username) return false;
      const data = await session.decrypt(session.deserialize(smsg.SDATA));
      const res = JSON.parse(bytesToUtf8(data));
      if (res.STATUS === QueryStatus.Success && cmd === Command.GET_PASSWORD_FOR_LOGIN_NAME) {
        const entry = res.Entries?.[0];
        if (entry && (
          entry.USR !== (payloadBody.USR ?? "") ||
          ![reply.url, entry.highLevelDomain, ...(Array.isArray(entry.sites) ? entry.sites : [])]
            .some((site) => matchesHost(site, hostname))
        )) return false;
      }
      if (res.STATUS === QueryStatus.Success && cmd === Command.DID_FILL_ONE_TIME_CODE) {
        const entries = normalizeOtpEntries(res.Entries).filter((entry) => entry.source === "totp");
        if (entries.length && !entries.some((entry) =>
          entry.username === (payloadBody.username ?? "") &&
          (expectedDomain != null
            ? entry.domain === expectedDomain
            : payloadBody.frameURLs.some((url) => matchesHost(entry.domain, new URL(url).hostname)))
        )) return false;
        res.Entries = entries.filter((entry) =>
          entry.username === (payloadBody.username ?? "") &&
          (expectedDomain == null || entry.domain === expectedDomain)
        );
      }
      response = res;
      return true;
    }, signal);
    if (this.session !== session || !this.ready) throw new Error("session changed");
    return response;
  }

  async getLoginNamesForURL(tabId, url) {
    if (!this.ready) throw new Error("not unlocked");
    const { hostname } = new URL(url);
    return this._withLock(async () => {
      const res = await this._encryptedQuery(
        Command.GET_LOGIN_NAMES_FOR_URL,
        tabId,
        hostname,
        { ACT: Action.GHOST_SEARCH, URL: hostname },
        5000,
      );
      if (res.STATUS === QueryStatus.Success)
        return (res.Entries ?? []).map((e) => ({ username: e.USR, sites: e.sites }));
      if (res.STATUS === QueryStatus.NoResults) return [];
      throw queryStatusError(res.STATUS);
    }, true);
  }

  async getPasswordForLoginName(tabId, url, loginName) {
    if (!this.ready) throw new Error("not unlocked");
    const { hostname } = new URL(url);
    return this._withAuthLock(async (signal) => {
      const res = await this._encryptedQuery(
        Command.GET_PASSWORD_FOR_LOGIN_NAME,
        tabId,
        // query by frame hostname, never loginName.sites which a page could point at another origin
        hostname,
        { ACT: Action.SEARCH, URL: hostname, USR: loginName.username },
        AUTH_RESPONSE_TIMEOUT_MS,
        0,
        undefined,
        signal,
      );
      if (res.STATUS === QueryStatus.Success) {
        const e = (res.Entries ?? [])[0];
        if (!e) return undefined;
        // reply is USR/PWD/customTitle/highLevelDomain/sites, no note or OTP seed
        return { username: e.USR, password: e.PWD, sites: e.sites };
      }
      if (res.STATUS === QueryStatus.NoResults) return undefined;
      throw queryStatusError(res.STATUS);
    });
  }

  // ACT maybeAdd lets the helper decide add-vs-update and drive the native save prompt
  async saveLogin(tabId, url, username, password) {
    if (!this.ready) throw new Error("not unlocked");
    if (!password) throw new Error("no password to save");
    const { hostname } = new URL(url);
    return this._withLock(async () => {
      if (!this.ready) throw new Error("not unlocked");
      const sdata = this.session.serialize(
        await this.session.encrypt({
          ACT: Action.MAYBE_ADD,
          URL: "",
          USR: "",
          PWD: "",
          NURL: hostname,
          NUSR: username ?? "",
          NPWD: password,
        }),
      );
      const body = {
        tabId,
        frameId: 0,
        payload: {
          QID: "CmdNewAccount4URL",
          SMSG: JSON.stringify({ TID: this.session.username, SDATA: sdata }),
        },
      };
      // ack is empty and confirmation happens in the native prompt, so a slow ack is not an error
      try {
        await this._send(Command.SET_PASSWORD_FOR_LOGIN_NAME_URL, body, 3000);
      } catch (e) {
        if (!/timeout/i.test(String(e?.message ?? e))) throw e;
      }
      return true;
    });
  }

  async getOneTimeCodes(tabId, frameId, frameUrls, username) {
    if (!this.ready) throw new Error("not unlocked");
    if (!this.canFillOneTimeCodes) return { entries: [], requiresAuth: false };
    const body = { ACT: Action.GHOST_SEARCH, TYPE: "oneTimeCodes", frameURLs: frameUrls };
    if (username) body.username = username;
    return this._withLock(async () => {
      const res = await this._encryptedQuery(Command.GET_ONE_TIME_CODES, tabId, null, body, 8000, frameId);
      const requiresAuth = !!res.RequiresUserAuthenticationToFill;
      if (res.STATUS === QueryStatus.Success) return { entries: normalizeOtpEntries(res.Entries), requiresAuth };
      if (res.STATUS === QueryStatus.NoResults) return { entries: [], requiresAuth };
      throw queryStatusError(res.STATUS);
    }, true);
  }

  // read at pick time so a code listed earlier isnt filled after it rotated
  async readOneTimeCode(tabId, frameId, frameUrls, username, domain) {
    if (!this.ready) throw new Error("not unlocked");
    const body = { ACT: Action.SEARCH, TYPE: "oneTimeCodes", frameURLs: frameUrls };
    if (username) body.username = username;
    return this._withAuthLock(async (signal) => {
      const res = await this._encryptedQuery(Command.DID_FILL_ONE_TIME_CODE, tabId, null, body, AUTH_RESPONSE_TIMEOUT_MS, frameId, domain, signal);
      if (res.STATUS === QueryStatus.Success) return normalizeOtpEntries(res.Entries);
      if (res.STATUS === QueryStatus.NoResults) return [];
      throw queryStatusError(res.STATUS);
    });
  }

  launchPasswordsApp({ searchUrl, newPasswordUrl, totpUri, totpPageUrl } = {}) {
    if (!this.port) throw new Error("not connected");
    const msg = { cmd: Command.LAUNCH_PASSWORDS_APP };
    if (totpUri) {
      if (!this.canSetUpTotp) throw new Error("this helper cant set up verification codes");
      msg.setUpTOTPURI = totpUri;
      if (totpPageUrl) msg.setUpTOTPPageURL = totpPageUrl;
    } else if (newPasswordUrl) {
      if (!this.canOpenPasswordsAppToNewPasswordSheet) throw new Error("this helper cant open the new-password sheet");
      msg.newPasswordWithSuggestedURL = newPasswordUrl;
    } else if (searchUrl) {
      msg.searchQueryURL = searchUrl;
    }
    this.port.postMessage(msg);
  }

  disconnect() {
    const port = this.port;
    this.port = undefined;
    this.session = undefined;
    this._rejectWaiters(new Error("connection closed"));
    this._setState(State.Disconnected);
    if (!port) return;
    try {
      port.postMessage({ cmd: Command.END });
    } catch (_) {}
    try {
      port.disconnect();
    } catch (_) {}
  }
}
