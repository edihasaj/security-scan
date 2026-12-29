// Shows the pages on this computer with invented results: npm run preview
import { readFile } from "node:fs/promises";
import http from "node:http";
import { handle } from "../app.mjs";
import { Desk } from "../desk.mjs";
import { Queue } from "../queue.mjs";

const ORIGIN = "http://127.0.0.1:8932", TYPES = { css: "text/css", js: "text/javascript", svg: "image/svg+xml", woff2: "font/woff2" };
const NAMES = { Shop: "shop-web shop-api checkout stock-sync", Mobile: "app-android app-ios push-service", "Internal tools": "admin deploy-scripts reports staff-login mail-worker backup-jobs",
  Websites: "landing docs blog careers status-page press-kit", Libraries: "ui-kit auth-client date-utils logger csv-tools maps pdf-export queue-lib" };
const groups = Object.fromEntries(Object.entries(NAMES).map(([name, list]) => [name, list.split(" ").map(repo => `acme/${repo}`)]));
const KEYS = { "shop-api": [["openai-api-key", "config/dev.yml", 12], ["azure-ad-client-secret", "config/dev.yml", 31], ["generic-api-key", "config/dev.yml", 44], ["private-key", "deploy/signing.pem", 1], ["generic-api-key", "src/cart.ts", 80]],
  "deploy-scripts": [["aws-access-token", ".env.production", 3], ["generic-api-key", ".env.production", 4]], "mail-worker": [["sendgrid-api-token", "wrangler.toml", 9]],
  docs: [["generic-api-key", "docs/api.md", 40]], "app-android": [["gcp-api-key", "app/google-services.json", 18]] };
const FLAWS = [["vite", "5.4.19", "critical", "5.4.21"], ["form-data", "4.0.3", "critical", "4.0.4"], ["next", "14.2.3", "critical", "14.2.35"], ["tar", "6.2.0", "high", "6.2.1"], ["axios", "1.6.0", "high", "1.12.0"], ["braces", "3.0.2", "medium", ""]];

const reports = Object.fromEntries(Object.values(groups).flat().map((repo, index) => [repo, {
  repo, commit: "4f1c2ab", finished: "2026-12-27T19:00:00+00:00", tools: { gitleaks: "8.30.1", "osv-scanner": "2.8.1" }, scanned_packages: index % 9 !== 7, unresolved: index === 13 ? ["requirements.txt"] : [], new: index === 1 ? 2 : 0,
  packages: index % 9 === 7 ? [] : FLAWS.slice(index * 5 % 7, index * 5 % 7 + index * 3 % 5).map(([name, version, level, fix], flaw) => ({ package: name, version, level, fix, score: "9.1", id: `GHSA-demo-${flaw}`, title: `Invented flaw in ${name}`, file: "package-lock.json" })),
  secrets: (KEYS[repo.slice(5)] ?? []).map(([rule, file, line]) => ({ rule, file, line, commit: "", date: "", current: true, print: `${rule}-${file}-${line}`.replace(/\W/g, "") })) }]));

const data = new Map(["acme/deploy-scripts", "acme/docs", "acme/maps"].map(repo => [`archived:${repo}`, "2026-12-27T19:00:00Z"]));
let status = { waiting: [], running: null };
const storage = { get: async key => data.get(key), put: async (key, value) => { for (const [name, item] of typeof key === "object" ? Object.entries(key) : [[key, value]]) data.set(name, item); }, delete: async key => data.delete(key),
  list: async ({ prefix }) => new Map([...data].filter(([key]) => key.startsWith(prefix))) };
const desk = new Desk(storage, { get: async repo => reports[repo] ?? null }), list = new Queue(storage);
const queue = { overview: async repos => ({ ...await desk.overview(repos), status, removed: await list.removed(), archived: await list.archived(), reviews: { shannon: { date: "2026-12-23", open: 2, resolved: 3 } } }), repository: async repo => ({ ...await desk.repository(repo), status, removed: (await list.removed())[repo] ?? null, archived: (await list.archived())[repo] ?? null }), remove: repo => list.remove(repo), restore: repo => list.restore(repo), mark: (...answer) => desk.mark(...answer),
  add: async ([repo, ...waiting]) => { status = { running: { repo }, waiting }; setTimeout(() => { status = { waiting: [], running: null }; }, 20_000); } };
const ASSETS = { fetch: async request => {
  const { pathname } = new URL(request.url);
  return new Response(await readFile(new URL(`../public${pathname}`, import.meta.url)), { headers: { "Content-Type": TYPES[pathname.split(".").pop()] } });
} };

http.createServer(async (incoming, outgoing) => {
  const body = incoming.method === "POST" ? Buffer.concat(await incoming.toArray()) : undefined;
  const response = await handle(new Request(ORIGIN + incoming.url, { method: incoming.method, headers: incoming.headers, body }), { CF_ACCESS_ORIGIN: ORIGIN, ASSETS }, groups, queue, async () => true);
  outgoing.writeHead(response.status, Object.fromEntries(response.headers)).end(Buffer.from(await response.arrayBuffer()));
}).listen(8932, "127.0.0.1", () => console.log(`Open ${ORIGIN}`));
