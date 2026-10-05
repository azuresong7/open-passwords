// a code is only valid for the exact challenge it was shown for, the client must never swap the challenge under the user

import { webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";

if (!globalThis.crypto) globalThis.crypto = webcrypto;

const results = [];
const ok = (name, cond, detail = "") => {
  results.push({ name, cond });
  console.log(`${cond ? "PASS" : "FAIL"} ${name}${cond ? "" : " -> " + detail}`);
};

const SRC = new URL("../../src/", import.meta.url);
const { SRPSession } = await import(new URL("srp.js", SRC));
const crypt = await import(new URL("crypto.js", SRC));
const { sha256, bigIntToBytes, bytesToBigInt, padBytes, utf8ToBytes, concatBytes, mod, powmod } = crypt;

const N = BigInt(
  "0x" +
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);
const NB = 384;
const g = 5n;

// salt is bytes and K a 32-byte digest, both hashed as-is never as trimmed bigints
class SrpServer {
  constructor({ pin, salt }) {
    this.pin = pin;
    this.salt = salt;
  }
  async start(username, A) {
    this.username = username;
    this.A = A;
    const innerHash = await sha256(utf8ToBytes(username + ":" + this.pin));
    const x = bytesToBigInt(await sha256(this.salt, innerHash));
    this.v = powmod(g, x, N);
    this.b = bytesToBigInt(crypt.randomBytes(32));
    const k = bytesToBigInt(await sha256(bigIntToBytes(N), padBytes(bigIntToBytes(g), NB)));
    this.B = mod(mod(k * this.v, N) + powmod(g, this.b, N), N);
    return { B: this.B, s: this.salt };
  }
  async sharedKey() {
    const u = bytesToBigInt(
      await sha256(padBytes(bigIntToBytes(this.A), NB), padBytes(bigIntToBytes(this.B), NB)),
    );
    const S = powmod(mod(this.A * powmod(this.v, u, N), N), this.b, N);
    return bytesToBigInt(await sha256(bigIntToBytes(S)));
  }
  async expectedM() {
    const K = await this.sharedKey();
    const hN = await sha256(bigIntToBytes(N));
    const hg = await sha256(padBytes(bigIntToBytes(g), NB));
    const xored = new Uint8Array(hN.length);
    for (let i = 0; i < hN.length; i++) xored[i] = hN[i] ^ hg[i];
    return sha256(
      xored,
      await sha256(utf8ToBytes(this.username)),
      this.salt,
      bigIntToBytes(this.A),
      bigIntToBytes(this.B),
      padBytes(bigIntToBytes(K), 32),
    );
  }
  async hamk(m) {
    const K = await this.sharedKey();
    return sha256(bigIntToBytes(this.A), m, padBytes(bigIntToBytes(K), 32));
  }
}

// one code per challenge, a failed verify burns it like the real helper
function makeHost({ salts, pins }) {
  const state = { codesShown: [], challenges: 0, server: null, live: false };
  let saltIdx = 0;
  let pinIdx = 0;

  const port = {
    _listeners: [],
    _disc: [],
    onMessage: { addListener: (fn) => port._listeners.push(fn) },
    onDisconnect: { addListener: (fn) => port._disc.push(fn) },
    disconnect() {},
    postMessage(msg) {
      setTimeout(() => void handle(msg), 0);
    },
  };
  const reply = (m) => port._listeners.forEach((fn) => fn(m));
  const b64 = (o) => Buffer.from(JSON.stringify(o), "utf8").toString("base64");
  const unb64 = (s) => JSON.parse(Buffer.from(s, "base64").toString("utf8"));
  const hex = (bytes) => "0x" + crypt.bytesToHex(bytes);
  const unhex = (s) => crypt.hexToBytes(String(s).replace(/^0x/, ""));

  async function handle(msg) {
    if (msg.cmd === 14) return reply({ cmd: 14, capabilities: { shouldUseBase64: false } });
    if (msg.cmd !== 2) return;
    const pake = unb64(msg.msg.PAKE);

    if (msg.msg.QID === "m0") {
      state.challenges++;
      const pin = pins[Math.min(pinIdx++, pins.length - 1)];
      const salt = salts[Math.min(saltIdx++, salts.length - 1)];
      state.codesShown.push(pin);
      state.server = new SrpServer({ pin, salt });
      state.live = true;
      const { B, s } = await state.server.start(pake.TID, bytesToBigInt(unhex(pake.A)));
      return reply({
        cmd: 2,
        payload: { PAKE: b64({ TID: pake.TID, MSG: 1, PROTO: 1, B: hex(bigIntToBytes(B)), s: hex(s) }) },
      });
    }

    if (!state.live) return reply({ cmd: 2, payload: { PAKE: b64({ TID: pake.TID, MSG: 3, ErrCode: 1 }) } });
    const expected = await state.server.expectedM();
    const got = unhex(pake.M);
    state.live = false;
    if (Buffer.compare(Buffer.from(expected), Buffer.from(got)) !== 0) {
      return reply({ cmd: 2, payload: { PAKE: b64({ TID: pake.TID, MSG: 3, ErrCode: 1 }) } });
    }
    const hamk = await state.server.hamk(got);
    return reply({ cmd: 2, payload: { PAKE: b64({ TID: pake.TID, MSG: 3, ErrCode: 0, HAMK: hex(hamk) }) } });
  }

  globalThis.chrome = { runtime: { connectNative: () => port, lastError: undefined } };
  return state;
}

const leadingZeroSalt = () => {
  const s = crypt.randomBytes(16);
  s[0] = 0x00; // the 1-in-256 case that used to be truncated
  return s;
};
const plainSalt = () => {
  const s = crypt.randomBytes(16);
  if (s[0] === 0) s[0] = 0x7f;
  return s;
};

async function freshClient() {
  // re-import per test so each run gets its own module-level client state
  const { ApplePasswords } = await import(new URL(`protocol.js?${Math.random()}`, SRC));
  const c = new ApplePasswords();
  await c.connect();
  return c;
}

{
  const host = makeHost({ salts: [plainSalt()], pins: ["123456"] });
  const c = await freshClient();
  await c.requestChallenge();
  let err = null;
  await c.verifyPin(host.codesShown[0]).catch((e) => (err = e));
  ok("the code shown on the Mac unlocks", c.state === "unlocked" && !err, String(err?.message));
}

// a salt whose first byte is 0x00 used to be truncated and reported as a wrong PIN
{
  const host = makeHost({ salts: [leadingZeroSalt()], pins: ["123456"] });
  const c = await freshClient();
  await c.requestChallenge();
  let err = null;
  await c.verifyPin(host.codesShown[0]).catch((e) => (err = e));
  ok("leading-zero salt still unlocks", c.state === "unlocked" && !err, String(err?.message));
}

{
  const salt = plainSalt();
  const s = new SRPSession(false);
  s.setServerPublicKey(2n, salt);
  s.sharedKey = bytesToBigInt(padBytes(new Uint8Array([0x00, 0x11, 0x22]), 32));
  const m = await s.computeM();
  const expected = await (async () => {
    const hN = await sha256(bigIntToBytes(N));
    const hg = await sha256(padBytes(bigIntToBytes(g), NB));
    const xored = new Uint8Array(hN.length);
    for (let i = 0; i < hN.length; i++) xored[i] = hN[i] ^ hg[i];
    return sha256(
      xored,
      await sha256(utf8ToBytes(s.username)),
      salt,
      bigIntToBytes(s.clientPublicKey),
      bigIntToBytes(2n),
      padBytes(bigIntToBytes(s.sharedKey), 32),
    );
  })();
  ok("leading-zero shared key hashes at full 32 bytes", Buffer.compare(Buffer.from(m), Buffer.from(expected)) === 0);
}

{
  const host = makeHost({ salts: [plainSalt()], pins: ["111111", "222222"] });
  const c = await freshClient();
  await c.requestChallenge();
  await c.requestChallenge({ ifNeeded: true });
  await c.requestChallenge({ ifNeeded: true });
  ok("ifNeeded reuses the live challenge (one code, not three)", host.challenges === 1, `challenges=${host.challenges}`);
  let err = null;
  await c.verifyPin(host.codesShown[0]).catch((e) => (err = e));
  ok("the first code still works after ifNeeded calls", c.state === "unlocked" && !err, String(err?.message));
}

{
  const host = makeHost({ salts: [plainSalt()], pins: ["111111", "222222"] });
  const c = await freshClient();
  await Promise.all([c.requestChallenge(), c.requestChallenge(), c.requestChallenge()]);
  ok("concurrent challenge requests show one code", host.challenges === 1, `challenges=${host.challenges}`);
}

{
  const host = makeHost({ salts: [plainSalt(), plainSalt()], pins: ["111111", "222222"] });
  const c = await freshClient();
  await c.requestChallenge();
  const firstCode = host.codesShown[0];
  await c.requestChallenge();
  let err = null;
  await c.verifyPin(firstCode).catch((e) => (err = e));
  ok("stale code fails as a wrong code, not a crash", !!err && c.state !== "unlocked", String(err?.message));
  await c.requestChallenge();
  let err2 = null;
  await c.verifyPin(host.codesShown[host.codesShown.length - 1]).catch((e) => (err2 = e));
  ok("the newest code unlocks right after a stale one", c.state === "unlocked" && !err2, String(err2?.message));
}

// verifying with no live challenge must not re-challenge and grade the old code against the new one
{
  const host = makeHost({ salts: [plainSalt(), plainSalt()], pins: ["111111", "222222"] });
  const c = await freshClient();
  await c.requestChallenge();
  let bad = null;
  await c.verifyPin("000000").catch((e) => (bad = e));
  ok("wrong code is rejected", !!bad && c.state !== "unlocked", String(bad?.message));
  ok("a spent challenge is not reusable", c.hasChallenge === false);

  let stale = null;
  await c.verifyPin("000000").catch((e) => (stale = e));
  ok(
    "next attempt asks for the NEW code instead of grading the old one",
    stale?.code === "challenge_reissued",
    `code=${stale?.code} msg=${stale?.message}`,
  );
  ok("and a fresh code is on screen for it", c.hasChallenge === true && host.challenges === 2, `challenges=${host.challenges}`);

  let err = null;
  await c.verifyPin(host.codesShown[host.codesShown.length - 1]).catch((e) => (err = e));
  ok("typing that new code unlocks (no infinite incorrect loop)", c.state === "unlocked" && !err, String(err?.message));
}

{
  const host = makeHost({ salts: [plainSalt(), plainSalt()], pins: ["111111", "222222"] });
  const c = await freshClient();
  await c.requestChallenge();
  c._challengeAt = Date.now() - 10 * 60_000;
  let err = null;
  await c.verifyPin(host.codesShown[0]).catch((e) => (err = e));
  ok("an expired code re-prompts", err?.code === "challenge_reissued" && host.challenges === 2, `${err?.code} challenges=${host.challenges}`);
}

{
  const host = makeHost({ salts: [plainSalt()], pins: ["123456"] });
  const c = await freshClient();
  await c.requestChallenge();
  await c.verifyPin(host.codesShown[0]);
  const timeouts = new Map();
  c._encryptedQuery = async (cmd, tabId, hostname, body, timeoutMs) => {
    timeouts.set(cmd, timeoutMs);
    return { STATUS: crypt.QueryStatus.NoResults };
  };
  await c.getPasswordForLoginName(1, "https://example.com", { username: "alice" });
  await c.readOneTimeCode(1, 0, ["https://example.com"], "alice");
  for (const cmd of [5, 17]) {
    const timeoutMs = timeouts.get(cmd);
    ok(
      `authentication request ${cmd} uses a 10-second timeout`,
      timeoutMs === 10_000,
      `timeoutMs=${timeoutMs}`,
    );
  }
}

async function unlockedClient() {
  const host = makeHost({ salts: [plainSalt()], pins: ["123456"] });
  const c = await freshClient();
  await c.requestChallenge();
  await c.verifyPin(host.codesShown[0]);
  return c;
}

async function settleWithin(promises) {
  let timer;
  try {
    return await Promise.race([
      Promise.all(promises),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve([]), 200);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function replyToQuery(client, message, result, withContext = true) {
  const iv = crypt.randomBytes(16);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    await client.session.getEncryptionKey(),
    crypt.utf8ToBytes(JSON.stringify(result)),
  ));
  await client._dispatch({
    cmd: message.cmd,
    ...(withContext ? { tabId: message.tabId, frameId: message.frameId, url: message.url } : {}),
    payload: { SMSG: {
      TID: client.session.username,
      SDATA: client.session.serialize(crypt.concatBytes(iv, ciphertext)),
    } },
  });
}

for (const cmd of [5, 17]) {
  const c = await unlockedClient();
  const session = c.session;
  await c._withLock(() => c._send(cmd, {}, 20)).catch(() => {});
  ok(`request ${cmd}: authentication timeout preserves the paired session`, c.ready && c.session === session);
  c.disconnect();
}

for (const cmd of [5, 17]) {
  for (const signal of [9, 10, "disconnect"]) {
    const c = await unlockedClient();
    const port = c.port;
    const postMessage = port.postMessage.bind(port);
    port.postMessage = (message) => {
      if (message.cmd !== cmd) return postMessage(message);
      if (signal === "disconnect") port._disc.forEach((listener) => listener());
      else port._listeners.forEach((listener) => listener({ cmd: signal }));
    };
    const pending = (cmd === 5
      ? c.getPasswordForLoginName(1, "https://example.com", { username: "alice" })
      : c.readOneTimeCode(1, 0, ["https://example.com"], "alice")
    ).then(
      () => "unexpected success",
      (error) => error.message,
    );
    const queued = c.getLoginNamesForURL(1, "https://example.com").then(
      () => "unexpected lookup",
      (error) => error.message,
    );
    const outcomes = await settleWithin([pending, queued]);
    ok(
      `request ${cmd}: ${signal} releases authentication and the queued lookup`,
      outcomes[0] === (signal === "disconnect" ? "connection closed" : "session locked") &&
        ["not unlocked", "session changed", "session locked", "connection closed"].includes(outcomes[1]) &&
        c._waiters.size === 0,
      JSON.stringify(outcomes),
    );
    if (!outcomes.length) c.disconnect();
    if (signal === "disconnect") {
      makeHost({ salts: [plainSalt()], pins: ["654321"] });
      await c.connect();
    }
    await c.requestChallenge();
    await c.verifyPin(signal === "disconnect" ? "654321" : "123456");
    ok(`request ${cmd}: can unlock again after ${signal} without reloading the extension`, c.ready);
  }

  const c = await unlockedClient();
  c.capabilities.canFillOneTimeCodes = true;
  const port = c.port;
  const session = c.session;
  const postMessage = port.postMessage.bind(port);
  let onRead = () => {};
  port.postMessage = (message) => {
    if (message.cmd === cmd) return onRead(message);
    if (message.cmd === 4 || message.cmd === 16) {
      return void replyToQuery(c, message, {
        STATUS: crypt.QueryStatus.Success,
        Entries: message.cmd === 4
          ? [{ USR: "alice", sites: ["example.com"] }]
          : [{ source: "totp", username: "alice", domain: "example.com" }],
      });
    }
    return postMessage(message);
  };
  const send = c._send.bind(c);
  c._send = (command, body, timeoutMs, accept, signal) => send(command, body, command === cmd ? 50 : timeoutMs, accept, signal);
  let readSettled = false;
  const pending = (cmd === 5
    ? c.getPasswordForLoginName(1, "https://example.com", { username: "alice" })
    : c.readOneTimeCode(1, 0, ["https://example.com"], "alice", "example.com")
  ).then(
    () => { readSettled = true; return "unexpected success"; },
    (error) => { readSettled = true; return error.message; },
  );
  const queued = Promise.all([
    c.getLoginNamesForURL(1, "https://example.com"),
    c.getOneTimeCodes(1, 0, ["https://example.com"]),
  ]).then(
    ([logins, codes]) => {
      ok(
        `request ${cmd}: password and OTP offers are available before authentication completes`,
        !readSettled && logins[0]?.username === "alice" && codes.entries[0]?.username === "alice",
      );
      return "lookups available";
    },
    (error) => error.message,
  );
  const outcomes = await settleWithin([pending, queued]);
  ok(
    `request ${cmd}: a silent cancellation releases the lock without re-pairing`,
    outcomes[0] === "timeout waiting for response" && outcomes[1] === "lookups available" &&
      c.ready && c.port === port && c.session === session && c._waiters.size === 0,
    JSON.stringify(outcomes),
  );
  if (!outcomes.length) c.disconnect();
  c._send = send;
  const posted = new Promise((resolve) => { onRead = resolve; });
  const retry = cmd === 5
    ? c.getPasswordForLoginName(1, "https://other.example", { username: "bob" })
    : c.readOneTimeCode(1, 0, ["https://other.example"], "bob", "other.example");
  const request = await posted;
  for (const [username, domain] of [["alice", "other.example"], ["bob", "example.com"]]) {
    await replyToQuery(c, request, {
      STATUS: crypt.QueryStatus.Success,
      Entries: cmd === 5
        ? [{ USR: username, PWD: "stale-password", sites: [domain] }]
        : [{ source: "totp", username, domain, code: "111111" }],
    }, false);
    ok(`request ${cmd}: a late reply for ${username}@${domain} cannot satisfy the retry`, c.ready && c._waiters.has(cmd));
  }
  await replyToQuery(c, request, {
    STATUS: crypt.QueryStatus.Success,
    Entries: cmd === 5
      ? [{ USR: "bob", PWD: "retry-password", sites: ["other.example"] }]
      : [{ source: "totp", username: "bob", domain: "other.example", code: "222222" }],
  }, false);
  const credential = await retry;
  ok(
    `request ${cmd}: retry fills only the selected account on the paired session`,
    c.session === session && (cmd === 5 ? credential.password === "retry-password" : credential[0]?.code === "222222"),
  );
  c.disconnect();
}

for (const cmd of [5, 17]) {
  const client = await unlockedClient();
  const port = client.port;
  const session = client.session;
  const postMessage = port.postMessage.bind(port);
  let onRead = () => {};
  port.postMessage = (message) => message.cmd === cmd ? onRead(message) : postMessage(message);
  const read = () => cmd === 5
    ? client.getPasswordForLoginName(1, "https://example.com", { username: "alice" })
    : client.readOneTimeCode(1, 0, ["https://example.com"], "alice", "example.com");
  const firstPosted = new Promise((resolve) => { onRead = resolve; });
  const first = read().then(() => "unexpected success", (error) => error.message);
  await firstPosted;
  const retryPosted = new Promise((resolve) => { onRead = resolve; });
  const retry = read().then(() => "retry success", (error) => error.message);
  const posted = await settleWithin([retryPosted]);
  ok(
    `request ${cmd}: selecting the same credential immediately starts a fresh native read`,
    posted.length === 1 && client.ready && client.session === session && client.port === port,
  );
  if (posted.length) {
    await replyToQuery(client, posted[0], {
      STATUS: crypt.QueryStatus.Success,
      Entries: cmd === 5
        ? [{ USR: "alice", PWD: "retry-password", sites: ["example.com"] }]
        : [{ source: "totp", username: "alice", domain: "example.com", code: "222222" }],
    });
    const outcomes = await settleWithin([first, retry]);
    ok(
      `request ${cmd}: the superseded read cannot fill and the fresh read succeeds`,
      outcomes[0] === "authentication superseded" && outcomes[1] === "retry success",
      JSON.stringify(outcomes),
    );
  }
  if (posted.length) {
    const requests = [];
    const latestPosted = new Promise((resolve) => {
      onRead = (message) => { requests.push(message); resolve(message); };
    });
    const rapid = Array.from({ length: 3 }, () => read().then(
      () => "retry success",
      (error) => error.message,
    ));
    const latest = await settleWithin([latestPosted]);
    ok(`request ${cmd}: rapid selections send only the latest native read`, latest.length === 1 && requests.length === 1);
    if (latest.length) {
      await replyToQuery(client, latest[0], {
        STATUS: crypt.QueryStatus.Success,
        Entries: cmd === 5
          ? [{ USR: "alice", PWD: "latest-password", sites: ["example.com"] }]
          : [{ source: "totp", username: "alice", domain: "example.com", code: "333333" }],
      });
    }
    const outcomes = await settleWithin(rapid);
    ok(
      `request ${cmd}: queued attempts are superseded without cancelling the latest read`,
      outcomes[0] === "authentication superseded" && outcomes[1] === "authentication superseded" &&
        outcomes[2] === "retry success" && client.ready && client._waiters.size === 0,
      JSON.stringify(outcomes),
    );
  }
  client.disconnect();
  await Promise.all([first, retry]);
}

const failed = results.filter((r) => !r.cond);
console.log(`\n==== ${results.length - failed.length}/${results.length} PASS ====`);
process.exit(failed.length ? 1 : 0);
