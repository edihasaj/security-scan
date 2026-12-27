import assert from "node:assert/strict";
import test from "node:test";
import { signedIn } from "../access.mjs";
import { handle } from "../app.mjs";
import { githubFetch, repositoryRead } from "../github.mjs";
import { details, overview } from "../page.mjs";
import { LIMIT_MS, Queue } from "../queue.mjs";

const REPO = "acme/app", ORIGIN = "https://scan.example.workers.dev";
const report = extra => ({ repo: REPO, commit: "abc", finished: "2026-01-01T00:01:00+00:00", scanned_packages: true, packages: [], secrets: [], ...extra });
const pack = name => ({ level: "high", score: "7.5", package: name, version: "1", id: "GHSA-1", file: "lock" });

function world(saved = {}) {
  const data = new Map(), log = [];
  let time = 1_000_000;
  const storage = {
    alarm: null, getAlarm: async () => storage.alarm, deleteAlarm: async () => { storage.alarm = null; }, get: async key => data.get(key), delete: async key => data.delete(key), setAlarm: async at => { storage.alarm = at; },
    put: async (key, value) => { for (const [name, item] of typeof key === "object" ? Object.entries(key) : [[key, value]]) data.set(name, item); },
  };
  const scanner = { job: { state: "idle" }, refuse: false,
    start: async repo => { log.push(`start ${repo}`); if (scanner.refuse) throw Error("no"); scanner.job = { state: "running", repo }; },
    result: async () => scanner.job, stop: async () => { log.push("stop"); scanner.job = { state: "idle" }; } };
  const reports = { get: async repo => saved[repo] ?? null, save: async (repo, value) => { saved[repo] = value; } };
  return { queue: new Queue(storage, reports, scanner, () => time), scanner, saved, storage, log, wait: ms => { time += ms; } };
}

test("scans one repository at a time and stops the container at the end", async () => {
  const { queue, scanner, saved, log } = world();
  await queue.add([REPO, "acme/two"]);
  await queue.add([REPO]);
  await queue.tick();
  await queue.tick();
  assert.deepEqual(log, [`start ${REPO}`]);
  scanner.job = { state: "done", repo: REPO, report: report() };
  await queue.tick();
  await queue.tick();
  scanner.job = { state: "done", repo: "acme/two", report: report({ repo: "acme/two" }) };
  await queue.tick();
  assert.deepEqual(log, [`start ${REPO}`, "start acme/two", "stop"]);
  assert.equal(saved[REPO].new, null);
  assert.deepEqual(await queue.status(), { waiting: [], running: null });
});

test("counts only findings missing from the previous scan", async () => {
  const { queue, scanner, saved } = world({ [REPO]: report({ packages: [pack("a")] }) });
  await queue.add([REPO]);
  await queue.tick();
  scanner.job = { state: "done", repo: REPO, report: report({ packages: [pack("a"), pack("b")] }) };
  await queue.tick();
  assert.equal(saved[REPO].new, 1);
});

test("asking again revives a queue that lost its alarm", async () => {
  const { queue, storage } = world();
  await queue.add([REPO]);
  storage.alarm = null;
  await queue.add([REPO]);
  assert.notEqual(storage.alarm, null);
  assert.deepEqual((await queue.status()).waiting, [REPO]);
});

for (const [name, damage] of [
  ["a failed scan", w => { w.scanner.job = { state: "failed", repo: REPO, error: "git clone exited 128" }; }],
  ["a lost container", w => { w.scanner.job = { state: "idle" }; }],
  ["a scan that hangs", w => { w.wait(LIMIT_MS + 1); }]]) {
  test(`${name} is retried once, then keeps old findings and says so`, async () => {
    const w = world({ [REPO]: report({ packages: [pack("a")] }) });
    await w.queue.add([REPO]);
    await w.queue.tick();
    damage(w);
    await w.queue.tick();
    assert.equal((await w.queue.status()).running.attempt, 2);
    damage(w);
    await w.queue.tick();
    assert.equal(w.saved[REPO].packages.length, 1);
    assert.ok(w.saved[REPO].error);
    assert.equal((await w.queue.status()).running, null);
  });
}

test("a slow answer keeps the scan, and a late result still counts", async () => {
  const w = world();
  await w.queue.add([REPO]);
  await w.queue.tick();
  const answer = w.scanner.result;
  w.scanner.result = async () => { throw Error("timeout"); };
  for (let poll = 0; poll < 5; poll++) await w.queue.tick();
  assert.equal((await w.queue.status()).running.attempt, 1);
  w.scanner.result = answer;
  w.wait(LIMIT_MS + 1);
  w.scanner.job = { state: "done", repo: REPO, report: report() };
  await w.queue.tick();
  assert.equal(w.saved[REPO].commit, "abc");
  assert.equal(w.saved[REPO].error, undefined);
});

test("a container that never answers is replaced", async () => {
  const w = world();
  await w.queue.add([REPO]);
  await w.queue.tick();
  w.scanner.result = async () => { throw Error("timeout"); };
  for (let poll = 0; poll < 6; poll++) await w.queue.tick();
  assert.equal((await w.queue.status()).running.attempt, 2);
});

test("a storage error does not strand the queue", async () => {
  const w = world();
  await w.queue.add([REPO]);
  await w.queue.tick();
  w.scanner.job = { state: "done", repo: REPO, report: report() };
  const save = w.queue.reports.save;
  w.queue.reports.save = async () => { throw Error("storage"); };
  w.storage.alarm = null;
  await assert.rejects(w.queue.tick());
  assert.notEqual(w.storage.alarm, null);
  w.queue.reports.save = save;
  await w.queue.tick();
  assert.equal(w.saved[REPO].commit, "abc");
  assert.equal(w.storage.alarm, null);
});

test("a scan asked for while the container stops is not forgotten", async () => {
  const w = world();
  await w.queue.add([REPO]);
  await w.queue.tick();
  w.scanner.job = { state: "done", repo: REPO, report: report() };
  const stop = w.scanner.stop;
  w.scanner.stop = async () => { await w.queue.add(["acme/two"]); await stop(); };
  await w.queue.tick();
  assert.notEqual(w.storage.alarm, null);
  w.scanner.stop = stop;
  await w.queue.tick();
  assert.equal((await w.queue.status()).running.repo, "acme/two");
});

test("an error that never goes away does not block the next repository", async () => {
  const w = world();
  await w.queue.add([REPO, "acme/two"]);
  await w.queue.tick();
  w.scanner.job = { state: "done", repo: REPO, report: { broken: true } };
  w.queue.reports.save = async () => { throw Error("storage"); };
  for (let tick = 0; tick < 5; tick++) await assert.rejects(w.queue.tick());
  assert.equal(w.log.at(-1), "stop");
  await w.queue.tick();
  assert.equal((await w.queue.status()).running.repo, "acme/two");
});

test("a repository without a lockfile does not look clean", () => {
  assert.match(overview({ Acme: [REPO] }, new Map([[REPO, report({ scanned_packages: false })]]), { waiting: [], running: null }), /Not checked: no lockfile/);
});

test("packages that were only partly checked are marked", () => {
  const partial = report({ unresolved: ["api/<b>.xml"] });
  assert.match(overview({ Acme: [REPO] }, new Map([[REPO, partial]]), { waiting: [], running: null }), /only partly checked/);
  assert.match(details(REPO, partial), /could not be looked up for .*api\/&#60;b&#62;\.xml/);
  assert.doesNotMatch(details(REPO, report()), /could not be looked up/);
});

test("a container that never starts does not block the next repository", async () => {
  const w = world();
  w.scanner.refuse = true;
  await w.queue.add([REPO, "acme/two"]);
  await w.queue.tick();
  assert.ok(w.saved[REPO].error);
  w.scanner.refuse = false;
  await w.queue.tick();
  assert.equal((await w.queue.status()).running.repo, "acme/two");
});

test("GitHub access is limited to reading listed repositories", async () => {
  const base = `https://github.com/${REPO}.git`;
  assert.equal(repositoryRead("GET", `${base}/info/refs?service=git-upload-pack`, [REPO]), REPO);
  assert.equal(repositoryRead("POST", `${base}/git-upload-pack`, [REPO]), REPO);
  for (const [method, url] of [["GET", `${base}/info/refs?service=git-receive-pack`], ["POST", `${base}/git-receive-pack`],
    ["GET", "https://github.com/acme/other.git/info/refs?service=git-upload-pack"], ["GET", `https://github.com/${REPO}/settings`],
    ["PUT", `${base}/git-upload-pack`], ["GET", `http://github.com/${REPO}.git/info/refs?service=git-upload-pack`],
    ["GET", `https://github.com:444/${REPO}.git/info/refs?service=git-upload-pack`], ["GET", `${base}/../other.git/info/refs?service=git-upload-pack`]])
    assert.equal(repositoryRead(method, url, [REPO]), null, `${method} ${url}`);
  const sent = [];
  const send = async (url, options) => { sent.push(options); return new Response("ok", { headers: { "Content-Encoding": "gzip", "Set-Cookie": "a=b", "Content-Type": "x/y" } }); };
  const request = new Request(`${base}/info/refs?service=git-upload-pack`, { headers: { Authorization: "Basic other", Cookie: "x=1" } });
  const answer = await githubFetch(request, { GITHUB_TOKEN_ACME: "secret" }, [REPO], send);
  assert.deepEqual([answer.status, [...answer.headers.keys()].sort()], [200, ["cache-control", "content-type"]]);
  assert.equal(sent[0].headers.get("Authorization"), `Basic ${btoa("x-access-token:secret")}`);
  assert.equal(sent[0].headers.get("Cookie"), null);
  assert.equal((await githubFetch(request, {}, [REPO], send)).status, 403);
  const moved = await githubFetch(request, { GITHUB_TOKEN_ACME: "secret" }, [REPO], async () => new Response(null, { status: 301, headers: { Location: "https://github.com/acme/new" } }));
  assert.match(`${moved.status} ${await moved.text()}`, /^404 Repository moved/);
});

test("the page needs sign-in, and a scan needs this site and a listed repository", async () => {
  const added = [];
  const queue = { status: async () => ({ waiting: [], running: null }), add: async repos => { added.push(repos); } };
  const secret = { rule: "<script>x</script>", file: "<img src=x>", line: 1, commit: "a", date: "", current: true };
  const reports = { get: async () => report({ secrets: [secret] }) };
  const call = (path, options, allowed = async () => true) =>
    handle(new Request(ORIGIN + path, options), { CF_ACCESS_ORIGIN: ORIGIN }, { Acme: [REPO] }, queue, reports, allowed);
  const post = (repo, origin) => call("/scan", { method: "POST", body: new URLSearchParams({ repo }), headers: origin ? { Origin: origin } : {} });
  assert.equal((await call("/", {}, undefined)).status, 200);
  assert.equal((await handle(new Request(`${ORIGIN}/`), { CF_ACCESS_ORIGIN: ORIGIN }, { Acme: [REPO] }, queue, reports)).status, 403);
  assert.equal((await post(REPO)).status, 400);
  assert.equal((await post(REPO, "https://evil.example")).status, 400);
  assert.equal((await post("acme/other", ORIGIN)).status, 400);
  assert.deepEqual(added, []);
  assert.equal((await post(REPO, ORIGIN)).status, 303);
  assert.equal((await post("", ORIGIN)).status, 303);
  assert.deepEqual(added, [[REPO], [REPO]]);
  const body = await (await call(`/r/${encodeURIComponent(REPO)}`)).text();
  assert.ok(!body.includes("<script>") && !body.includes("<img"));
  assert.equal((await call("/r/acme%2Fother")).status, 404);
});

test("the GitHub handler is assigned, because a static field never reaches the library", async () => {
  const source = await (await import("node:fs/promises")).readFile(new URL("../worker.mjs", import.meta.url), "utf8");
  assert.match(source, /^Scanner\.outboundByHost = /m);
  assert.doesNotMatch(source, /static outbound/);
});

test("every repository is listed once, under one platform", async () => {
  const { groups } = JSON.parse(await (await import("node:fs/promises")).readFile(new URL("../targets.example.json", import.meta.url), "utf8"));
  const repos = Object.values(groups).flat();
  assert.equal(new Set(repos.map(repo => repo.toLowerCase())).size, repos.length);
  for (const repo of repos) assert.match(repo, /^[\w-]+\/[\w.-]+$/);
  const page = overview(groups, new Map(), { waiting: [], running: null });
  for (const name of Object.keys(groups)) assert.ok(page.includes(`>${name}</th>`));
});

test("only a valid Cloudflare Access token for this app signs in", async context => {
  const settings = { CF_ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com", CF_ACCESS_AUD: "app", CF_ACCESS_ORIGIN: ORIGIN };
  const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) };
  const [real, other] = await Promise.all([1, 2].map(() => crypto.subtle.generateKey(algorithm, true, ["sign", "verify"])));
  const jwk = { ...await crypto.subtle.exportKey("jwk", real.publicKey), kid: "one" };
  context.mock.method(globalThis, "fetch", async () => Response.json({ keys: [jwk] }));
  const encode = value => Buffer.from(value).toString("base64url");
  const token = async (claims = {}, key = real.privateKey, header = {}) => {
    const now = Date.now() / 1000;
    const body = `${encode(JSON.stringify({ alg: "RS256", kid: "one", ...header }))}.${encode(JSON.stringify({ iss: "https://team.cloudflareaccess.com", aud: ["app"], exp: now + 60, ...claims }))}`;
    return `${body}.${encode(new Uint8Array(await crypto.subtle.sign(algorithm.name, key, new TextEncoder().encode(body))))}`;
  };
  const enter = async (jwt, env = settings, origin = ORIGIN, extra = {}) =>
    signedIn(new Request(`${origin}/`, { headers: { ...(jwt ? { "Cf-Access-Jwt-Assertion": jwt } : {}), ...extra } }), env);
  assert.equal(await enter(await token()), true);
  assert.equal(await enter(), false);
  assert.equal(await enter("a.b.c"), false);
  assert.equal(await enter(await token({}, other.privateKey)), false);
  assert.equal(await enter(await token({ aud: ["another"] })), false);
  assert.equal(await enter(await token({ iss: "https://evil.cloudflareaccess.com" })), false);
  assert.equal(await enter(await token({ exp: 1 })), false);
  assert.equal(await enter(await token({}, real.privateKey, { alg: "none" })), false);
  assert.equal(await enter(await token(), settings, "https://other.example"), false);
  assert.equal(await enter(await token(), settings, ORIGIN, { Origin: "https://evil.example" }), false);
  const owned = { ...settings, OWNER_EMAILS: "Me@example.com, two@example.com" };
  assert.equal(await enter(await token({ email: "me@example.com" }), owned), true);
  assert.equal(await enter(await token({ email: "other@example.com" }), owned), false);
  assert.equal(await enter(await token(), owned), false);
  for (const name of Object.keys(settings)) assert.equal(await enter(await token(), { ...settings, [name]: "" }), false, name);
});
