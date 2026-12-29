import { attackTotals, keyFiles, packageUpdates, standing, TOOLS } from "./model.mjs";

export const escape = value => String(value ?? "").replace(/[&<>"']/g, letter => `&#${letter.charCodeAt(0)};`);
const count = (number, one, many = `${one}s`) => `${number} ${number === 1 ? one : many}`;
const day = iso => iso ? new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }) : "";
const link = repo => `/r/${encodeURIComponent(repo)}`;
const short = repo => repo.split("/")[1];

const shell = (title, tone, body, busy = false) => `<!doctype html><html lang="en" data-tone="${tone}"${busy ? " data-busy" : ""}><head><meta charset="utf-8">` +
  `<meta name="viewport" content="width=device-width"><title>${escape(title)}</title><link rel="icon" href="/icon.svg"><link rel="preload" href="/archivo.woff2" as="font" type="font/woff2" crossorigin>` +
  `<link rel="stylesheet" href="/style.css"><script src="/app.js" defer></script></head><body>${body}</body></html>`;
const button = (action, label, fields, style = "", about = "") => `<form method="post" action="${action}">` +
  Object.entries(fields).map(([name, value]) => `<input type="hidden" name="${name}" value="${escape(value)}">`).join("") + `<button${style ? ` class="${style}"` : ""}${about ? ` aria-label="${escape(`${label}: ${about}`)}"` : ""}>${label}</button></form>`;

const by = (tool, tools = {}) => `<span class="by">Found by <a rel="noreferrer" target="_blank" href="${TOOLS[tool].link}">${tool}</a>${tools?.[tool] ? ` ${escape(tools[tool])}` : ""}</span>`;

// One confirm box per page. On the overview, app.js fills in the repository you picked.
const confirmRemove = (repo = "", keys = 0) => `<dialog id="remove" aria-labelledby="remove-title"><form method="post" action="/remove"><input type="hidden" name="repo" value="${escape(repo)}">` +
  `<h2 id="remove-title">Remove <span>${escape(repo && short(repo))}</span>?</h2><p>It leaves this page and is skipped by every scan. Nothing changes on GitHub. Its results and your answers are kept, so you can restore it later.</p>` +
  `<p class="alert"${keys ? "" : " hidden"}><b>It still has <span>${count(keys, "file")}</span> that may hold a real key.</b> Removing it here does not make a key safe.</p>` +
  `<div class="actions"><button type="button" class="quiet" data-close autofocus>Cancel</button><button class="danger">Remove</button></div></form></dialog>`;
const opener = (repo, keys, style) => `<button type="button" class="${style}" data-remove="${escape(repo)}" data-keys="${keys}" aria-haspopup="dialog" aria-label="Remove ${escape(short(repo))}">Remove</button>`;

// ---- Overview

const TONES = { keys: "red", critical: "amber", high: "calm", clear: "calm", failed: "calm", waiting: "calm" };

function headline(items, flaws) {
  const files = items.reduce((sum, item) => sum + item.keys.length, 0);
  const critical = items.filter(item => item.critical).length;
  if (files) return ["red", count(files, "file"), `may hold a real key, across ${count(items.filter(item => item.keys.length).length, "repository", "repositories")}.`];
  if (flaws) return ["amber", count(flaws, "flaw"), `from attack tests ${flaws === 1 ? "is" : "are"} still open.`];
  if (critical) return ["amber", count(critical, "repository", "repositories"), `${critical === 1 ? "has" : "have"} a critical package update waiting.`];
  const missed = items.filter(item => !item.finished).length;
  if (missed === items.length) return ["calm", "No results yet.", "Press Scan everything to start."];
  return ["calm", "Nothing urgent.", missed ? `${count(missed, "repository has", "repositories have")} not been checked yet.` : "No likely keys and no critical packages."];
}

const weight = item => item.keys.length * 4 + (item.critical ?? 0) * 2 + (item.high ?? 0) * 0.25;
const skyline = (groups, most) => `<div class="skyline" aria-hidden="true">${groups.map(([, items]) => `<div style="--n:${items.length}">${items.map(item =>
  `<a tabindex="-1" class="${item.state}" href="${link(item.repo)}" title="${escape(item.repo)}" style="--h:${Math.round(4 + 96 * (weight(item) / most) ** 0.7)}%"></a>`).join("")}</div>`).join("")}</div>`;

const reason = item => {
  const parts = [];
  if (item.keys?.length) parts.push(`<b class="red">${count(item.keys.length, "file")} to check</b>`);
  if (item.critical) parts.push(`<b class="amber">${item.critical} critical</b>`);
  if (item.high) parts.push(`${item.high} high`);
  if (item.less) parts.push(`${item.less} less likely`);
  if (item.state === "clear" && !item.unchecked && !item.less) parts.push('<span class="ok">Clear</span>');
  if (item.unchecked) parts.push("No lockfile to check");
  if (item.partly) parts.push("Partly checked");
  if (item.state === "waiting") parts.push("Not scanned yet");
  if (item.fresh) parts.push(`<b>${item.fresh} new</b>`);
  if (item.error) parts.push('<b class="red">Last scan failed</b>');
  return parts.join('<i aria-hidden="true"></i>');
};

function start(items, tools) {
  const keys = items.filter(item => item.keys.length).sort((a, b) => b.keys.length - a.keys.length).slice(0, 5);
  const packages = items.filter(item => item.critical).sort((a, b) => b.critical - a.critical).slice(0, 5);
  const list = (title, hint, tool, rows) => rows.length ? `<section><h2>${title}</h2>${by(tool, tools)}<p>${hint}</p><ol>${rows.join("")}</ol></section>` : "";
  const row = (item, what, detail) => `<li><a href="${link(item.repo)}"><strong>${escape(short(item.repo))}</strong><span>${what}</span><small>${escape(detail)}</small></a></li>`;
  return `<div class="start">${list("Check these keys first", "Replace a real one where it was issued. Deleting it from the code is not enough.", "gitleaks",
    keys.map(item => row(item, count(item.keys.length, "file"), item.keys.slice(0, 2).join(", "))))}` +
    `${list("Then update these packages", "They have a known critical flaw.", "osv-scanner", packages.map(item => row(item, `${item.critical} critical`, item.worst.join(", "))))}</div>`;
}

// One card per tool, all built the same way: what it does, what it found, and when.
function checks(items, tools, attacks, last) {
  const done = items.filter(item => item.finished), where = list => `in ${count(list.length, "repository", "repositories")}`;
  const scanned = (list, total, label, tone, checked) => done.length ? { number: total, label, tone: total ? tone : "", more: total ? where(list) : `${count(checked, "repository", "repositories")} checked`, when: `Monthly, last ${day(last)}` }
    : { number: "–", tone: "none", label: "No results yet", when: "Monthly" };
  const attacked = totals => !totals ? { number: "–", tone: "none", label: "No report yet", when: "Run by you" } : totals.broken ? { number: "–", tone: "none", label: "Summary unavailable", when: "Run by you" }
    : { number: totals.open, label: "open", tone: totals.open ? "amber" : "", more: `${totals.resolved} resolved`, when: `Reviewed <time datetime="${totals.date}">${day(totals.date)}</time>` };
  const keys = items.filter(item => item.keys.length), files = keys.reduce((sum, item) => sum + item.keys.length, 0), critical = items.filter(item => item.critical);
  const checked = done.filter(item => !item.unchecked).length;
  const results = { gitleaks: scanned(keys, files, `${files === 1 ? "file" : "files"} to check`, "red", done.length),
    "osv-scanner": done.length && !checked && !critical.length
      ? { number: "–", tone: "none", label: "No lockfiles to check", when: `Monthly, last ${day(last)}` }
      : scanned(critical, critical.reduce((sum, item) => sum + item.critical, 0), "critical", "amber", checked),
    Shannon: attacked(attacks.shannon), Strix: attacked(attacks.strix) };
  return `<section class="checks" id="checks" aria-label="Results by tool"><ul>${Object.entries(TOOLS).map(([name, tool]) => {
    const { number, label, tone = "", more = "", when } = results[name];
    return `<li data-tool="${name}"><h2><a rel="noreferrer" target="_blank" href="${tool.link}">${name}</a>${tools[name] ? ` <small>${escape(tools[name])}</small>` : ""}</h2><p>${tool.about}</p>` +
      `<p class="result"><b${tone ? ` class="${tone}"` : ""}>${number}</b> <span>${label}</span></p><p>${more}</p><p class="when">${when}</p></li>`;
  }).join("")}</ul><p>Scan everything runs gitleaks and osv-scanner. You run Shannon and Strix yourself and add their totals. None of them checks cloud settings.</p></section>`;
}

const leftOut = (removed, open) => removed.length ? `<details class="fold removed" id="removed"${open ? " open" : ""}><summary>Removed <span>${removed.length}</span></summary><p>Not scanned and not counted above.</p>` +
  `<ul class="cards">${removed.map(([repo, when]) => `<li class="card"><div><a href="${link(repo)}"><strong>${escape(short(repo))}</strong></a> <small>${escape(repo.split("/")[0])}, removed ${day(when)}</small></div>` +
  `<div class="actions">${button("/restore", "Restore", { repo }, "quiet", short(repo))}</div></li>`).join("")}</ul></details>` : "";

const archive = items => items.length ? `<details class="fold removed" id="archived"><summary>Archived on GitHub <span>${items.length}</span></summary><p>Not scanned, and their findings are not counted above. These are the last results. A real key still works until you replace it.</p>` +
  `<ul class="cards">${items.map(item => `<li class="card"><div><a href="${link(item.repo)}"><strong>${escape(short(item.repo))}</strong></a> <small>${escape(item.repo.split("/")[0])}</small></div><span>${reason(item)}</span></li>`).join("")}</ul></details>` : "";

export function overview(groups, { status, summaries, marks, removed = {}, archived = {}, reviews }, just) {
  const gone = Object.values(groups).flat().filter(repo => removed[repo]).map(repo => [repo, removed[repo]]).sort((a, b) => b[1].localeCompare(a[1]));
  const stand = repo => ({ repo, ...standing(summaries[repo], marks) });
  const resting = Object.values(groups).flat().filter(repo => archived[repo] && !removed[repo]).map(stand);
  const platforms = Object.entries(groups).map(([name, repos]) => [name, repos.filter(repo => !removed[repo] && !archived[repo])]).filter(([, repos]) => repos.length).map(([name, repos]) => [name, repos.map(stand)]);
  const items = platforms.flatMap(([, list]) => list);
  const attacks = { shannon: attackTotals(reviews?.shannon), strix: attackTotals(reviews?.strix) };
  const [tone, big, rest] = headline(items, (attacks.shannon?.open ?? 0) + (attacks.strix?.open ?? 0));
  const left = status.waiting.length + (status.running ? 1 : 0), busy = left > 0;
  const last = items.map(item => item.finished).filter(Boolean).sort().at(-1);
  // Archived repositories stay in the total. Each one leaves the queue when its turn comes.
  const total = items.length + resting.length, size = count(total, "repository", "repositories");
  const progress = busy ? `<p class="progress" role="status"><span style="--p:${Math.round(100 * (1 - left / Math.max(total, left)))}%"></span>Scanning ${escape(short(status.running?.repo ?? status.waiting[0]))}. ${left > 1 ? `${left} of ${Math.max(total, left)} still to go.${resting.length ? ` Archived and skipped: ${resting.length}.` : ""}` : "Last one."}</p>`
    : `<p>${size}${resting.length ? `, ${resting.length} of them archived and skipped` : ""}. ${last ? `Last scanned ${day(last)}. ` : ""}Runs by itself on the 1st of each month.</p>`;
  const rows = platforms.map(([name, list]) => `<section class="platform"><h3>${escape(name)} <span>${list.length}</span></h3><ul>${list.map(item =>
    `<li data-name="${escape(`${item.repo} ${name}`.toLowerCase())}" data-state="${[item.keys.length && "keys", item.critical && "critical", item.error && "failed"].filter(Boolean).join(" ")}">` +
    `<a href="${link(item.repo)}"><strong>${escape(short(item.repo))}</strong><span>${reason(item)}</span><time>${status.running?.repo === item.repo ? "scanning" : status.waiting.includes(item.repo) ? "queued" : day(item.finished)}</time></a>${opener(item.repo, item.keys.length, "drop")}</li>`).join("")}</ul></section>`).join("");
  const tools = items.filter(item => item.tools?.gitleaks).sort((a, b) => b.finished.localeCompare(a.finished))[0]?.tools ?? {};
  const matching = state => items.filter(item => state === "failed" ? item.error : state === "keys" ? item.keys.length : item.critical).length;
  const chip = (value, label) => `<label><input type="radio" name="show" value="${value}"${value ? "" : " checked"}><span>${label}</span></label>`;
  return shell("Security scans", tone, `<header class="field"><div class="bar"><span>Security scans</span>${button("/scan", "Scan everything", { repo: "" }, "solid")}</div>` +
    `<h1><b>${big}</b> ${rest}</h1>${progress}${skyline(platforms, Math.max(1, ...items.map(weight)))}</header><main>${gone.some(([repo]) => repo === just) ? `<div class="notice" role="status"><span><b>${escape(short(just))}</b> is removed and will not be scanned.</span>${button("/restore", "Undo", { repo: just }, "quiet", short(just))}</div>` : ""}${checks(items, tools, attacks, last)}${start(items, tools)}<noscript><style>.tools input,.tools fieldset,.drop{display:none}</style></noscript>` +
    `<div class="tools"><h2>All repositories</h2><input type="search" id="find" placeholder="Find a repository" aria-label="Find a repository"><fieldset><legend>Show</legend>${chip("", "All")}${chip("keys", `Keys ${matching("keys")}`)}` +
    `${chip("critical", `Critical ${matching("critical")}`)}${matching("failed") ? chip("failed", `Failed ${matching("failed")}`) : ""}</fieldset></div><div id="list">${rows}<p id="none" hidden>No repository matches.</p></div>` +
    `${archive(resting)}${leftOut(gone)}</main>${confirmRemove()}`, busy);
}

// ---- One repository

const NAMES = { "generic-api-key": "Password or key", "private-key": "Private key", "azure-ad-client-secret": "Microsoft app secret", "openai-api-key": "OpenAI key", "aws-access-token": "AWS key",
  "gcp-api-key": "Google API key", "sendgrid-api-token": "SendGrid key", "github-pat": "GitHub token", "huggingface-access-token": "Hugging Face token", "stripe-access-token": "Stripe key",
  "curl-auth-header": "Login in a curl command", "curl-auth-user": "Login in a curl command", jwt: "Signed token (JWT)", "pkcs12-file": "Certificate file" };
const named = rule => NAMES[rule] ?? rule.replaceAll("-", " ").replace(/^./, letter => letter.toUpperCase());
const source = (repo, commit, file, line) => `https://github.com/${repo}/blob/${encodeURIComponent(commit)}/${file.split("/").map(encodeURIComponent).join("/")}#L${Number(line)}`;

function keyCard(repo, report, item) {
  const spots = item.kinds.map(kind => `<li><b>${escape(named(kind.rule))}</b> <span class="rule">${escape(kind.rule)}</span> ${kind.spots.slice(0, 8).map(spot =>
    `<a rel="noreferrer" target="_blank" href="${escape(source(repo, spot.commit || report.commit, item.file, spot.line))}">${item.current ? `line ${escape(spot.line)}` : `${escape(spot.date)}`}</a>`).join(" ")}` +
    `${kind.spots.length > 8 ? ` and ${kind.spots.length - 8} more` : ""}</li>`).join("");
  const answer = { repo, keys: item.prints.join(" ") };
  const actions = !item.prints.length ? "<small>Scan again to answer</small>"
    : item.state ? `<span class="ok">${item.state === "replaced" ? "Replaced" : "Not a real key"}</span>${button("/mark", "Undo", { ...answer, state: "open" }, "quiet", item.file)}`
    : button("/mark", item.count > 1 ? "I replaced them" : "I replaced it", { ...answer, state: "replaced" }, "quiet", item.file) + button("/mark", item.count > 1 ? "Not real keys" : "Not a real key", { ...answer, state: "harmless" }, "quiet", item.file);
  return `<li class="card"><div><code>${escape(item.file)}</code><ul class="spots">${spots}</ul></div><div class="actions">${actions}</div></li>`;
}

function packageCard(item) {
  const flaws = item.advisories.map(flaw => `<li><b class="${escape(flaw.level)}">${escape(flaw.level)}</b> <a rel="noreferrer" target="_blank" href="https://osv.dev/vulnerability/${encodeURIComponent(flaw.id)}">${escape(flaw.title || flaw.id)}</a> <span class="rule">${escape(flaw.id)}</span></li>`).join("");
  const target = item.fix ? `<span class="to">Update to ${escape(item.fix)}${item.unfixed ? `, ${count(item.unfixed, "flaw")} without a fix` : ""}</span>` : `<span class="to none">${item.known ? "No safe version listed" : ""}</span>`;
  return `<li class="package"><details id="${escape(`${item.package} ${item.version}`)}"><summary><strong>${escape(item.package)}</strong><span class="from">${escape(item.version)}</span>${target}` +
    `<b class="${escape(item.level)}">${escape(item.level)}</b><small>${count(item.advisories.length, "flaw")}</small></summary><ul>${flaws}</ul><p>In ${item.files.map(file => `<code>${escape(file)}</code>`).join(", ")}</p></details></li>`;
}

export function details(repo, report, marks, status, removed = null, archived = null) {
  const queued = status.running?.repo === repo ? "Scanning now" : status.waiting.includes(repo) ? "Waiting to be scanned" : "";
  const controls = keys => removed ? button("/restore", "Restore", { repo, back: "1" }, "solid")
    : `<div class="actions">${opener(repo, keys, "outline")}${queued ? `<span role="status">${queued}</span>` : button("/scan", "Scan again", { repo, back: "1" }, "solid")}</div>`;
  const top = (big, rest, keys = 0) => `<header class="field small"><div class="bar"><a href="/">All repositories</a>${controls(keys)}</div>` +
    `<h1><b>${escape(short(repo))}</b> ${big}</h1><p>${rest}</p></header>`;
  const away = removed ? `<p class="alert"><b>You removed this repository on ${day(removed)}.</b> It is not scanned any more, so these results can be out of date.</p>`
    : archived ? `<p class="alert"><b>This repository is archived on GitHub, so it is not scanned.</b> These results can be out of date. A real key in it still works until you replace it.</p>` : "";
  const failed = away + (report?.error ? `<p class="alert"><b>The last scan failed.</b> ${escape(report.error)}${report.packages ? " The results below are older." : ""}</p>` : "");
  if (!report?.packages) return shell(repo, "calm", `${top("has no results yet.", "")}<main>${failed}</main>${removed ? "" : confirmRemove(repo)}`, Boolean(queued));

  const files = keyFiles(report, marks), updates = packageUpdates(report);
  const pick = group => files.filter(item => item.group === group && !item.state);
  const [likely, unsure, sample, old] = ["likely", "unsure", "sample", "old"].map(pick), done = files.filter(item => item.state);
  const critical = updates.filter(item => item.level === "critical"), other = updates.filter(item => item.level !== "critical");
  const tone = likely.length ? "red" : critical.length ? "amber" : "calm";
  const cards = list => `<ul class="cards">${list.map(item => keyCard(repo, report, item)).join("")}</ul>`;
  const fold = (id, title, hint, list) => list.length ? `<details class="fold" id="${id}"><summary>${title} <span>${list.length}</span></summary><p>${hint}</p>${cards(list)}</details>` : "";
  const packages = !report.scanned_packages ? "<p>There is no lockfile, so packages could not be checked.</p>" : !updates.length ? '<p class="ok">No known flaws in its packages.</p>'
    : `<ul class="packages">${(critical.length ? critical : other).map(packageCard).join("")}</ul>` + (critical.length && other.length ? `<details class="fold" id="less"><summary>Less urgent <span>${other.length}</span></summary><ul class="packages">${other.map(packageCard).join("")}</ul></details>` : "");
  const partly = report.unresolved?.length ? `<p class="alert">Indirect packages could not be looked up for ${report.unresolved.map(file => `<code>${escape(file)}</code>`).join(", ")}. ` +
    "Some may be missing, and version ranges are judged by the oldest allowed one. A lockfile fixes this.</p>" : "";
  const big = likely.length ? `has ${count(likely.length, "file")} to check.` : critical.length ? `needs ${count(critical.length, "critical update")}.` : "has nothing urgent.";
  return shell(repo, tone, `${top(big, `<a rel="noreferrer" target="_blank" href="https://github.com/${escape(repo)}">${escape(repo)}</a> at ${escape(report.commit)}, scanned ${day(report.finished)}`, likely.length)}<main>${failed}` +
    `<section><h2>Keys</h2>${by("gitleaks", report.tools)}${likely.length ? `<p>These look most like real keys. That is a guess from the file and the type, so open each one. Values are never stored here.</p>${cards(likely)}`
      : `<p class="ok">${done.length ? "You have dealt with every file that looked like a real key." : "Nothing looks like a real key."}</p>`}` +
    fold("unsure", "Probably fine", "Text that looks random but sits in ordinary code.", unsure) + fold("sample", "Tests and documentation", "Usually made-up values.", sample) +
    fold("old", "In old history or another branch", "Not in the current code. A real key here still works until you replace it.", old) + fold("done", "Dealt with", "Your answer counts for exactly these keys, wherever they were copied. Any other key shows up again.", done) +
    `</section><section><h2>Packages</h2>${by("osv-scanner", report.tools)}${partly}${packages}</section></main>${removed ? "" : confirmRemove(repo, likely.length)}`, Boolean(queued));
}
export const message = (title, text) => shell(title, "calm", `<header class="field small"><div class="bar"><a href="/">All repositories</a></div><h1><b>${escape(title)}</b></h1><p>${escape(text)}</p></header>`);
