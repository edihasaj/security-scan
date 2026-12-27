const STYLE = `
:root{--ink:#1d2a24;--paper:#f3efe4;--card:#fbf9f2;--line:#d5cdb9;--red:#a92b1f;--amber:#8f560a;--green:#2c6b4a}
@media(prefers-color-scheme:dark){:root{--ink:#e9e4d5;--paper:#141b18;--card:#1c2521;--line:#35423b;--red:#ff8a7a;--amber:#f0b45c;--green:#7fd0a4}}
*{box-sizing:border-box}body{margin:0;color:var(--ink);background:repeating-linear-gradient(0deg,transparent 0 27px,color-mix(in srgb,var(--line) 35%,transparent) 27px 28px),var(--paper);
font:16px/1.5 Charter,"Iowan Old Style","Noto Serif",Georgia,serif}main{max-width:1060px;margin:auto;padding:28px 16px 60px}
h1{font-size:2rem;letter-spacing:-.02em;margin:0;overflow-wrap:anywhere}p{margin:.4rem 0 1.2rem}a{color:inherit}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-top:4px solid var(--ink)}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:.8rem;font-weight:600}th.group{font-size:1.1rem;padding-top:22px}td.n,.code{font-family:"SF Mono","Roboto Mono",Menlo,monospace;font-size:.85rem}.code{overflow-wrap:anywhere}td.date{white-space:nowrap}
.critical,.bad{color:var(--red);font-weight:700}.high{color:var(--red)}.medium,.warn{color:var(--amber)}.good{color:var(--green)}
button{font:inherit;font-size:.9rem;padding:6px 14px;border:1px solid var(--ink);background:var(--ink);color:var(--paper);cursor:pointer}
button.quiet{background:transparent;color:var(--ink)}button:disabled{opacity:.4;cursor:default}button:focus-visible,a:focus-visible{outline:3px solid var(--amber);outline-offset:2px}
form{display:inline}h2{margin:2rem 0 .6rem}`;

export const escape = value => String(value ?? "").replace(/[&<>"']/g, letter => `&#${letter.charCodeAt(0)};`);
const shell = (title, body, refresh = false) => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
  `${refresh ? '<meta http-equiv="refresh" content="15">' : ""}<title>${escape(title)}</title><style>${STYLE}</style><main>${body}</main></html>`;
const button = (label, repo, disabled, quiet) => `<form method="post" action="/scan"><input type="hidden" name="repo" value="${escape(repo)}">` +
  `<button${quiet ? ' class="quiet"' : ""}${disabled ? " disabled" : ""}>${label}</button></form>`;
const number = (value, style) => `<td class="n ${value ? style : "good"}">${value}</td>`;

function row(repo, report, busy) {
  let cells = '<td colspan="7">Not scanned yet</td>';
  if (report?.packages) {
    const count = level => report.packages.filter(item => item.level === level).length;
    const current = report.secrets.filter(item => item.current).length;
    cells = (report.scanned_packages ? number(count("critical"), "critical") + number(count("high"), "high") +
      number(report.packages.length - count("critical") - count("high"), "warn") : '<td colspan="3" class="warn">Not checked: no lockfile</td>') + number(current, "critical") +
      number(report.secrets.length - current, "warn") + `<td class="n">${report.new === null ? "first scan" : escape(report.new)}</td>` +
      `<td class="date">${escape(report.finished.slice(0, 10))}</td>`;
  }
  const partly = report?.unresolved?.length ? '<br><span class="warn">Packages only partly checked</span>' : "";
  const note = report?.error ? `<br><span class="bad">Last scan failed: ${escape(report.error)}</span>` : "";
  return `<tr><td><a href="/r/${encodeURIComponent(repo)}">${escape(repo)}</a>${note}${partly}</td>${cells}<td>${button("Scan", repo, busy, true)}</td></tr>`;
}

export function overview(groups, reports, { waiting, running }) {
  const active = Boolean(running || waiting.length);
  const status = active ? `Scanning ${escape(running?.repo ?? waiting[0])}, ${waiting.length} waiting. This page refreshes itself.`
    : "Runs by itself on the 1st of each month.";
  const rows = Object.entries(groups).map(([name, repos]) => `<tr><th class="group" colspan="9">${escape(name)}</th></tr>` +
    repos.map(repo => row(repo, reports.get(repo), waiting.includes(repo) || running?.repo === repo)).join("")).join("");
  return shell("Security scans", `<h1>Security scans</h1><p>${status}</p><p>${button("Scan everything", "", waiting.length > 0)}</p>` +
    '<div class="wrap"><table><tr><th>Repository</th><th>Critical packages</th><th>High packages</th><th>Other packages</th><th>Possible secrets now</th>' +
    `<th>History or other branches</th><th>New</th><th>Scanned</th><th></th></tr>${rows}</table></div>` +
    "<p>Possible secrets need a human look: some are test values. Finding none does not prove an app is safe. Attack tests are not part of this page.</p>", active);
}

export function details(repo, report) {
  const top = `<p><a href="/">All repositories</a></p><h1>${escape(repo)}</h1>`;
  if (!report?.packages) return shell(repo, `${top}<p>${report?.error ? `Scan failed: ${escape(report.error)}` : "No finished scan yet."}</p>`);
  const packages = report.packages.map(item => `<tr><td class="${escape(item.level)}">${escape(item.level)} ${escape(item.score)}</td>` +
    `<td class="code">${escape(item.package)} ${escape(item.version)}</td><td class="code"><a rel="noreferrer" href="https://osv.dev/vulnerability/${encodeURIComponent(item.id)}">` +
    `${escape(item.id)}</a></td><td class="code">${escape(item.file)}</td></tr>`).join("");
  const secrets = report.secrets.map(item => `<tr><td class="${item.current ? "bad" : "warn"}">${item.current ? "In the code now" : "In history or another branch"}</td>` +
    `<td>${escape(item.rule)}</td><td class="code">${escape(item.file)}:${escape(item.line)}</td><td class="code">${escape(item.commit)} ${escape(item.date)}</td></tr>`).join("");
  const partly = report.unresolved?.length ? `<p class="warn">Indirect packages could not be looked up for <span class="code">${report.unresolved.map(escape).join(", ")}</span>. ` +
    "Some may be missing, and versions given as a range are judged by the oldest allowed one. A lockfile fixes this.</p>" : "";
  const none = "<tr><td>None found</td></tr>";
  return shell(repo, `${top}<p>Commit <span class="code">${escape(report.commit)}</span>, scanned ${escape(report.finished.slice(0, 16).replace("T", " "))} UTC</p>` +
    (report.error ? `<p class="bad">The latest scan failed (${escape(report.error)}), so these results are older.</p>` : "") +
    `<h2>Possible secrets</h2><p>Values are never stored here.</p><div class="wrap"><table><tr><th>Where</th><th>Type</th><th>File</th><th>Commit</th></tr>${secrets || none}</table></div>` +
    `<h2>Vulnerable packages</h2>${report.scanned_packages ? "" : "<p>No package lockfile was found, so packages were not checked.</p>"}${partly}` +
    `<div class="wrap"><table><tr><th>Severity</th><th>Package</th><th>Advisory</th><th>File</th></tr>${packages || none}</table></div>`);
}
export const message = (title, text) => shell(title, `<h1>${escape(title)}</h1><p>${escape(text)}</p>`);
