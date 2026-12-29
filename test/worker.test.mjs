import assert from "node:assert/strict";
import test from "node:test";
import { signedIn } from "../access.mjs";
import { handle } from "../app.mjs";
import { Desk } from "../desk.mjs";
import { githubFetch, isArchived, repositoryRead } from "../github.mjs";
import { keyFiles, packageUpdates, standing, summarise } from "../model.mjs";
import { details, overview } from "../page.mjs";
import { LIMIT_MS, PAUSE_MS, Queue } from "../queue.mjs";

const REPO = "acme/app", ORIGIN = "https://scan.example.workers.dev";
const report = extra => ({ repo: REPO, commit: "abc", finished: "2026-01-01T00:01:00+00:00", scanned_packages: true, packages: [], secrets: [], ...extra });
const idle = { waiting: [], running: null };
const view = saved => ({ status: idle, summaries: Object.fromEntries(Object.entries(saved).map(([repo, value]) => [repo, summarise(value)])), marks: {} });
const leak = (rule, file, extra) => ({ rule, file, line: 1, commit: "", date: "", current: true, print: `${rule}${file}`.replace(/\W/g, ""), ...extra });
const pack = name => ({ level: "high", score: "7.5", package: name, version: "1", id: "GHSA-1", file: "lock" });

function world(saved = {}) {
  const data = new Map(), log = [];
  let time = 1_000_000;
  const storage = {
    alarm: null, getAlarm: async () => storage.alarm, deleteAlarm: async () => { storage.alarm = null; }, get: async key => data.get(key), delete: async key => data.delete(key), setAlarm: async at => { storage.alarm = at; },
    put: async (key, value) => { for (const [name, item] of typeof key === "object" ? Object.entries(key) : [[key, value]]) data.set(name, item); },
    list: async ({ prefix }) => new Map([...data].filter(([key]) => key.startsWith(prefix))),
  };
  const scanner = { job: { state: "idle" }, refuse: false, archived: async () => false,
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
  assert.match(overview({ Acme: [REPO] }, view({ [REPO]: report({ scanned_packages: false }) })), /No lockfile to check/);
});

test("packages that were only partly checked are marked", () => {
  const partial = report({ unresolved: ["api/<b>.xml"] });
  assert.match(overview({ Acme: [REPO] }, view({ [REPO]: partial })), /Partly checked/);
  assert.match(details(REPO, partial, {}, idle), /could not be looked up for .*api\/&#60;b&#62;\.xml/);
  assert.doesNotMatch(details(REPO, report(), {}, idle), /could not be looked up/);
});

test("a container that never starts does not block the next repository", async () => {
  const w = world();
  w.scanner.refuse = true;
  await w.queue.add([REPO, "acme/two"]);
  await w.queue.tick();
  await w.queue.tick();
  assert.deepEqual([w.log.length, w.saved[REPO]], [1, undefined], "waits before trying again");
  for (let start = 2; start <= 5; start++) { w.wait(PAUSE_MS); await w.queue.tick(); }
  assert.equal(w.log.filter(entry => entry.startsWith("start")).length, 5);
  assert.match(w.saved[REPO].error, /did not start/);
  w.scanner.refuse = false;
  await w.queue.tick();
  assert.equal((await w.queue.status()).running.repo, "acme/two");
});

test("a scan goes ahead once the container can start again", async () => {
  const w = world();
  w.scanner.refuse = true;
  await w.queue.add([REPO]);
  await w.queue.tick();
  w.scanner.refuse = false;
  w.wait(PAUSE_MS);
  await w.queue.tick();
  w.scanner.job = { state: "done", repo: REPO, report: report() };
  await w.queue.tick();
  assert.deepEqual([w.saved[REPO].commit, w.saved[REPO].error], ["abc", undefined]);
});

test("a removed repository is skipped until it is restored, and keeps its results", async () => {
  const w = world({ [REPO]: report() });
  await w.queue.add([REPO, "acme/two"]);
  await w.queue.remove("acme/two");
  assert.deepEqual((await w.queue.status()).waiting, [REPO]);
  await w.queue.add([REPO, "acme/two"]);
  assert.deepEqual((await w.queue.status()).waiting, [REPO]);
  assert.deepEqual(Object.keys(await w.queue.removed()), ["acme/two"]);
  await w.queue.restore("acme/two");
  await w.queue.add(["acme/two"]);
  assert.deepEqual((await w.queue.status()).waiting, [REPO, "acme/two"]);
  assert.ok(w.saved[REPO]);
});

test("a removed repository leaves the counts and is listed for restoring", () => {
  const groups = { Main: [REPO], Other: ["acme/two"] }, data = view({ [REPO]: report({ secrets: [leak("private-key", "a.pem")] }), "acme/two": report() });
  const before = overview(groups, data), after = overview(groups, { ...data, removed: { [REPO]: "2026-12-28T10:00:00Z" } }, REPO);
  assert.match(before, /may hold a real key, across/);
  assert.match(before, /data-remove="acme\/app" data-keys="1"/);
  assert.match(after, /Nothing urgent/);
  assert.doesNotMatch(after, /<h3>Main/);
  assert.match(after, /action="\/restore"/);
  assert.match(after, /is removed and will not be scanned/);
  assert.doesNotMatch(overview(groups, data, "<script>"), /class="notice"/);
  const page = details(REPO, report(), {}, idle, "2026-12-28T10:00:00Z");
  assert.match(page, /You removed this repository on 28 Dec/);
  assert.doesNotMatch(page, /Scan again|action="\/remove"/);
});

test("an archived repository is skipped, and scanned again once it is not", async () => {
  const w = world({ [REPO]: report() }), says = { [REPO]: true };
  w.scanner.archived = async repo => repo in says ? says[repo] : false;
  await w.queue.add([REPO, "acme/two"]);
  await w.queue.tick();
  assert.deepEqual([w.log, Object.keys(await w.queue.archived())], [[], [REPO]], "no container for it");
  assert.notEqual(w.storage.alarm, null);
  await w.queue.tick();
  assert.deepEqual(w.log, ["start acme/two"]);
  assert.ok(w.saved[REPO], "its results stay");
  w.scanner.job = { state: "done", repo: "acme/two", report: report({ repo: "acme/two" }) };
  await w.queue.tick();
  says[REPO] = null;
  await w.queue.add([REPO]);
  await w.queue.tick();
  assert.deepEqual([(await w.queue.status()).running, Object.keys(await w.queue.archived())], [null, [REPO]], "no answer changes nothing");
  says[REPO] = false;
  await w.queue.add([REPO]);
  await w.queue.tick();
  assert.deepEqual([(await w.queue.status()).running.repo, await w.queue.archived()], [REPO, {}]);
});

test("a repository is scanned when GitHub does not say whether it is archived", async () => {
  const w = world();
  w.scanner.archived = async () => null;
  await w.queue.add([REPO]);
  await w.queue.tick();
  assert.deepEqual(w.log, [`start ${REPO}`]);
});

test("changes made while GitHub answers are kept", async () => {
  const w = world();
  w.scanner.archived = async () => { await w.queue.remove(REPO); await w.queue.add(["acme/three"]); return true; };
  await w.queue.add([REPO, "acme/two"]);
  await w.queue.tick();
  assert.deepEqual([(await w.queue.status()).waiting, await w.queue.archived()], [["acme/two", "acme/three"], {}]);
  w.scanner.archived = async () => { await w.queue.add(["acme/four"]); return false; };
  await w.queue.tick();
  assert.deepEqual([(await w.queue.status()).running.repo, (await w.queue.status()).waiting], ["acme/two", ["acme/three", "acme/four"]]);
});

test("asking whether a repository is archived uses its owner's key and never guesses", async () => {
  const sent = [], env = { GITHUB_TOKEN_ACME: "secret" };
  const answer = (body, status = 200) => async (url, options) => { sent.push([url, options]); return new Response(body, { status }); };
  assert.equal(await isArchived(REPO, env, answer('{"archived":true}')), true);
  assert.equal(await isArchived(REPO, env, answer('{"archived":false}')), false);
  assert.deepEqual([sent[0][0], sent[0][1].headers.Authorization, sent[0][1].redirect], [`https://api.github.com/repos/${REPO}`, "Bearer secret", "manual"]);
  for (const send of [answer("{}"), answer("no json"), answer('{"archived":true}', 404), async () => { throw Error("offline"); }]) assert.equal(await isArchived(REPO, env, send), null);
  assert.equal(await isArchived(REPO, {}, async () => assert.fail("no key, no request")), null);
});

test("an archived repository leaves the counts and says why", () => {
  const groups = { Main: [REPO], Other: ["acme/two"] }, data = view({ [REPO]: report({ secrets: [leak("private-key", "a.pem")] }), "acme/two": report() }), when = { [REPO]: "2026-12-29T10:00:00Z" };
  const page = overview(groups, { ...data, archived: when });
  assert.match(page, /Nothing urgent/);
  assert.doesNotMatch(page, /<h3>Main/);
  assert.match(page, /Archived on GitHub <span>1<\/span>.*href="\/r\/acme%2Fapp".*1 file to check/s);
  assert.doesNotMatch(overview(groups, { ...data, archived: when, removed: when }), /Archived on GitHub/, "a removed one is listed once");
  assert.doesNotMatch(overview(groups, data), /Archived on GitHub/);
  const detail = details(REPO, report(), {}, idle, null, when[REPO]);
  assert.match(detail, /archived on GitHub, so it is not scanned/);
  assert.match(detail, /Scan again/, "asks GitHub again");
});

test("the overview counts archived repositories in the total", () => {
  const groups = { Main: [REPO, "acme/two", "acme/three", "acme/four"] }, archived = { "acme/two": "2026-12-29T10:00:00Z" }, removed = { "acme/four": "2026-12-28T10:00:00Z" };
  const page = extra => overview(groups, { ...view({ [REPO]: report() }), ...extra });
  assert.match(page({ archived, removed }), /<p>3 repositories, 1 of them archived and skipped\. Last scanned 1 Jan\./);
  assert.match(page({}), /<p>4 repositories\. Last scanned/);
  const status = { running: { repo: REPO }, waiting: ["acme/two"] };
  assert.match(page({ archived, removed, status }), /Scanning app\. 2 of 3 still to go\. Archived and skipped: 1\./);
  assert.match(page({ status: { ...status, waiting: [] } }), /Scanning app\. Last one\./);
});

test("an answer about a key also counts on the overview", () => {
  const key = leak("private-key", "a.pem"), data = view({ [REPO]: report({ secrets: [key] }) });
  assert.match(overview({ Acme: [REPO] }, data), /may hold a real key/);
  assert.match(overview({ Acme: [REPO] }, { ...data, marks: { [key.print]: "harmless" } }), /Nothing urgent/);
});

test("removing and restoring need this site and a listed repository", async () => {
  const calls = [], queue = { remove: async repo => { calls.push(["remove", repo]); }, restore: async repo => { calls.push(["restore", repo]); } };
  const post = (path, fields, origin = ORIGIN) => handle(new Request(ORIGIN + path, { method: "POST", body: new URLSearchParams(fields), headers: { Origin: origin } }), { CF_ACCESS_ORIGIN: ORIGIN }, { Acme: [REPO] }, queue, async () => true);
  for (const path of ["/remove", "/restore"]) {
    assert.equal((await post(path, { repo: REPO }, "https://other.example")).status, 400);
    assert.equal((await post(path, { repo: "acme/other" })).status, 400);
    assert.equal((await post(path, { repo: "" })).status, 400);
  }
  assert.deepEqual(calls, []);
  assert.equal((await post("/remove", { repo: REPO })).headers.get("Location"), "/?removed=acme%2Fapp");
  assert.equal((await post("/restore", { repo: REPO })).headers.get("Location"), "/");
  assert.equal((await post("/restore", { repo: REPO, back: "1" })).headers.get("Location"), "/r/acme%2Fapp");
  assert.deepEqual(calls, [["remove", REPO], ["restore", REPO], ["restore", REPO]]);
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

test("the page needs sign-in, and changes need this site and a listed repository", async () => {
  const calls = [];
  const secret = leak("<script>x</script>", "<img src=x>.env"), found = report({ secrets: [secret], packages: [{ ...pack("<u>"), title: "<script>", fix: "<i>" }] });
  const queue = { overview: async () => view({ [REPO]: found }), repository: async () => ({ report: found, marks: {}, status: idle }),
    add: async repos => { calls.push(repos); }, mark: async (...args) => { calls.push(args); return args[1][0] !== "gone"; } };
  const env = { CF_ACCESS_ORIGIN: ORIGIN, ASSETS: { fetch: async () => new Response("asset") } };
  const call = (path, options, allowed = async () => true) => handle(new Request(ORIGIN + path, options), env, { Acme: [REPO] }, queue, allowed);
  const post = (path, fields, origin = ORIGIN) => call(path, { method: "POST", body: new URLSearchParams(fields), headers: origin ? { Origin: origin } : {} });
  assert.equal((await call("/")).status, 200);
  for (const path of ["/", "/app.js", "/r/acme%2Fapp"]) assert.equal((await handle(new Request(ORIGIN + path), env, { Acme: [REPO] }, queue)).status, 403, path);
  assert.equal(await (await call("/app.js")).text(), "asset");
  assert.equal((await call("/archivo-license.txt")).status, 404);
  const answer = { repo: REPO, keys: "k1 k2", state: "harmless" };
  for (const path of ["/scan", "/mark"]) {
    assert.equal((await post(path, answer, null)).status, 400);
    assert.equal((await post(path, answer, "https://evil.example")).status, 400);
    assert.equal((await post(path, { ...answer, repo: "acme/other" })).status, 400);
  }
  assert.equal((await post("/mark", { ...answer, repo: "" })).status, 400);
  assert.equal((await post("/mark", { ...answer, state: "gone" })).status, 400);
  assert.deepEqual(calls, []);
  assert.equal((await post("/scan", { repo: REPO })).headers.get("Location"), "/");
  assert.equal((await post("/scan", { repo: "" })).status, 303);
  assert.equal((await post("/mark", answer)).headers.get("Location"), "/r/acme%2Fapp");
  assert.equal((await post("/mark", { ...answer, keys: "gone" })).status, 409);
  assert.deepEqual(calls.slice(0, 3), [[REPO], [REPO], [REPO, ["k1", "k2"], "harmless"]]);
  for (const path of ["/", `/r/${encodeURIComponent(REPO)}`]) {
    const body = await (await call(path)).text();
    assert.ok(!body.includes("<script>") && !body.includes("<img") && !body.includes("<u>") && !body.includes("<i>"), path);
  }
  assert.equal((await call("/r/acme%2Fother")).status, 404);
});

test("likely keys come first, and samples do not count", () => {
  const found = report({ secrets: [leak("generic-api-key", "src/app.ts"), leak("openai-api-key", "config/dev.yml"), leak("generic-api-key", ".env.production"),
    leak("openai-api-key", "tests/fake.ts"), leak("generic-api-key", ".env.example"), leak("openai-api-key", "old.ts", { current: false })] });
  assert.deepEqual(Object.fromEntries(keyFiles(found).map(item => [item.file, item.group])),
    { "src/app.ts": "unsure", "config/dev.yml": "likely", ".env.production": "likely", "tests/fake.ts": "sample", ".env.example": "sample", "old.ts": "old" });
  assert.deepEqual(standing(summarise(found)).keys.sort(), [".env.production", "config/dev.yml"]);
});

test("an answer settles one exact key everywhere, and never a different one", async () => {
  const key = (print, file, line = 1, current = true) => leak("openai-api-key", file, { print, line, current });
  const saved = { [REPO]: report({ secrets: [key("one", ".env"), key("one", "config.yml"), key("one", ".env", 1, false)] }) };
  const data = new Map();
  const storage = { get: async name => data.get(name), put: async (name, value) => { data.set(name, value); }, delete: async name => data.delete(name),
    list: async ({ prefix }) => new Map([...data].filter(([name]) => name.startsWith(prefix))) };
  const desk = new Desk(storage, { get: async repo => saved[repo] ?? null, save: async (repo, value) => { saved[repo] = value; } });
  const state = async () => { const { summaries, marks } = await desk.overview([REPO]); return standing(summaries[REPO], marks); };
  assert.equal((await state()).keys.length, 2);
  assert.equal(await desk.mark(REPO, ["one"], "replaced"), true);
  assert.deepEqual([(await state()).state, (await state()).less], ["clear", 0]);
  await desk.save(REPO, report({ secrets: [key("two", ".env", 1)] }));
  assert.deepEqual((await state()).keys, [".env"], "a new key in the same place");
  assert.equal(await desk.mark(REPO, ["one"], "harmless"), false, "an answer from an old page");
  assert.equal(await desk.mark(REPO, [], "harmless"), false);
  await desk.save(REPO, report({ secrets: [key("one", ".env"), key("two", ".env", 2)] }));
  const { report: latest, marks } = await desk.repository(REPO);
  assert.deepEqual(keyFiles(latest, marks).map(item => [item.state, item.prints]).sort(), [[null, ["two"]], ["replaced", ["one"]]]);
  await desk.mark(REPO, ["one"], "open");
  assert.deepEqual((await desk.repository(REPO)).marks, {});
  assert.equal(await desk.salt(), await desk.salt());
});

test("a report saved while the overview reads an old one is not overwritten", async () => {
  const data = new Map(), storage = { get: async name => data.get(name), put: async (name, value) => { data.set(name, value); }, list: async ({ prefix }) => new Map([...data].filter(([name]) => name.startsWith(prefix))) };
  const desk = new Desk(storage, { save: async () => {}, get: async () => { await desk.save(REPO, report({ commit: "new", finished: "2027-01-01T00:00:00+00:00" })); return report(); } });
  assert.equal((await desk.overview([REPO])).summaries[REPO].finished.slice(0, 4), "2027");
  assert.equal((await desk.overview([REPO])).summaries[REPO].finished.slice(0, 4), "2027");
});

test("every finding names the tool that reported it", () => {
  const found = report({ tools: { gitleaks: "8.30.1", "osv-scanner": "2.8.1" }, packages: [pack("vite")], secrets: [leak("jwt", ".env")] });
  for (const page of [overview({ Acme: [REPO] }, view({ [REPO]: found })), details(REPO, found, {}, idle)])
    assert.match(page, /Found by <a[^>]*>gitleaks<\/a> 8\.30\.1/);
  assert.match(overview({ Acme: [REPO] }, view({ [REPO]: found })), /id="checks".*gitleaks<\/a> <small>8\.30\.1.*osv-scanner<\/a> <small>2\.8\.1/s);
  assert.match(details(REPO, found, {}, idle), /<span class="rule">jwt<\/span>.*osv-scanner<\/a> 2\.8\.1.*<span class="rule">GHSA-1<\/span>/s);
  assert.match(details(REPO, report({ secrets: [leak("jwt", ".env")] }), {}, idle), /Found by <a[^>]*>gitleaks<\/a><\/span>/, "an older report without versions");
});

// The text of each tool's card, keyed by tool.
const cards = page => Object.fromEntries([...page.matchAll(/<li data-tool="([^"]+)">([\s\S]*?)<\/li>/g)].map(([, tool, card]) => [tool, card]));
const plain = card => card.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
const ATTACK = { date: "2026-12-23", open: 2, resolved: 3 };

test("all four tools share one panel above the results, each with the same parts", () => {
  const found = report({ packages: [{ ...pack("vite"), level: "critical" }], secrets: [leak("jwt", ".env")] });
  const page = overview({ Acme: [REPO] }, { ...view({ [REPO]: found }), reviews: { shannon: ATTACK } }), all = cards(page);
  assert.deepEqual(Object.keys(all), ["gitleaks", "osv-scanner", "Shannon", "Strix"]);
  assert.ok(page.indexOf('id="checks"') < page.indexOf('class="start"'), "the panel comes first");
  const parts = card => [...card.matchAll(/<(h2|p)\b/g)].map(([, tag]) => tag).join(" ");
  for (const card of Object.values(all)) assert.equal(parts(card), "h2 p p p p", "aligned rows need the same parts");
  assert.match(plain(all.gitleaks), /1 file to check in 1 repository Monthly, last /);
  assert.match(plain(all["osv-scanner"]), /1 critical in 1 repository Monthly, last /);
  assert.match(plain(all.Shannon), /2 open 3 resolved Reviewed 23 Dec$/);
  assert.match(all.Shannon, /<time datetime="2026-12-23">/);
  assert.match(plain(all.Strix), /No report yet Run by you$/);
  assert.doesNotMatch(page.match(/<section class="checks"[\s\S]*?<\/section>/)[0], /<form\b|<button\b|<input\b/i, "the panel starts nothing");
});

test("a tool without results says so instead of showing a zero", () => {
  for (const data of [view({}), { ...view({}), reviews: {} }]) {
    const all = cards(overview({ Acme: [REPO] }, data));
    for (const tool of ["gitleaks", "osv-scanner"]) assert.match(plain(all[tool]), /– No results yet Monthly$/);
    for (const tool of ["Shannon", "Strix"]) assert.match(plain(all[tool]), /– No report yet Run by you$/);
  }
  const clean = cards(overview({ Acme: [REPO, "acme/two"] }, view({ [REPO]: report({ scanned_packages: 0 }) })));
  assert.match(plain(clean.gitleaks), /0 files to check 1 repository checked/);
  assert.match(plain(clean["osv-scanner"]), /– No lockfiles to check/, "no lockfile means not checked");
});

test("open attack findings keep the page from saying nothing is urgent", () => {
  const page = (reviews, saved = report()) => overview({ Acme: [REPO] }, { ...view({ [REPO]: saved }), reviews });
  assert.match(page({}), /data-tone="calm".*Nothing urgent/s);
  assert.match(page({ shannon: ATTACK, strix: { ...ATTACK, open: 1 } }), /data-tone="amber".*3 flaws<\/b> from attack tests are still open/s);
  assert.match(page({ shannon: { ...ATTACK, open: 0 } }), /Nothing urgent/);
  assert.match(page({ shannon: ATTACK }, report({ secrets: [leak("jwt", ".env")] })), /data-tone="red".*may hold a real key/s, "a possible key still comes first");
});

test("invalid attack totals are reported, never shown", () => {
  const injected = "<script>alert(1)</script>";
  const invalid = [{ date: injected }, { date: "2026-02-30" }, { date: "2023-13-01" }, { date: 20261223 }, { open: injected }, { resolved: "<img src=x onerror=alert(1)>" },
    { open: 2.5 }, { open: -1 }, { open: "2", resolved: "3" }, { open: Number.NaN }];
  for (const wrong of invalid) {
    const page = overview({ Acme: [REPO] }, { ...view({ [REPO]: report() }), reviews: { shannon: { ...ATTACK, ...wrong }, strix: { ...ATTACK, open: 0 } } }), all = cards(page);
    assert.match(plain(all.Shannon), /– Summary unavailable Run by you$/, JSON.stringify(wrong));
    assert.match(plain(all.Strix), /0 open 3 resolved/, JSON.stringify(wrong));
    assert.doesNotMatch(page, /alert\(1\)|<img|onerror=/i, JSON.stringify(wrong));
    assert.match(page, /Nothing urgent/, "a broken total does not count");
  }
});

test("the overview never calls unchecked or failed repositories clear", () => {
  const page = saved => overview({ Acme: [REPO, "acme/two"] }, { status: idle, marks: {}, summaries: Object.fromEntries(Object.entries(saved).map(([repo, value]) => [repo, summarise(value)])) });
  assert.match(page({ [REPO]: report() }), /1 repository has not been checked yet/);
  const failed = page({ [REPO]: report(), "acme/two": { repo: "acme/two", error: "no access" } });
  assert.match(failed, /Last scan failed/);
  assert.match(failed, /Failed 1/);
  assert.match(page({ [REPO]: report({ secrets: [leak("generic-api-key", "src/a.ts"), leak("jwt", "x", { current: false })], new: 2 }) }), /2 less likely.*2 new/);
});

test("advisories for one package become one update", () => {
  const flaw = (id, level, fix) => ({ ...pack("vite"), version: "5.4.1", id, level, fix });
  const [update] = packageUpdates(report({ packages: [flaw("A", "high", "5.4.10"), flaw("B", "critical", "5.4.10"), flaw("C", "low", "")] }));
  assert.deepEqual([update.level, update.fix, update.unfixed, update.advisories.length], ["critical", "5.4.10", 1, 3]);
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
  const page = overview(groups, view({}));
  for (const name of Object.keys(groups)) assert.ok(page.includes(`<h3>${name} `));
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
