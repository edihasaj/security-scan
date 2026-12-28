// Turns raw scan reports into what a person needs to decide: which keys to check and which packages to update.
export const LEVELS = ["critical", "high", "medium", "low", "unknown"];
const SAMPLE = /(^|\/)(tests?|__tests__|e2e|fixtures?|playwright|cypress|specs?|docs?|examples?|mocks?|testdata|samples?|evidence)\/|(^|\/)(test_|conftest)|[._-](test|spec|smoke)\.|\.mdx?$|\.(example|template|sample)$/i;
const SETTINGS = /(^|\/)\.(env|npmrc|netrc)|\.(ya?ml|toml|ini|conf|properties|tfvars|pem|key)$|compose/i;
const NOISY = new Set(["generic-api-key", "curl-auth-header", "curl-auth-user"]);
// Everything that can find something. A finding belongs to the tool that reported it.
export const TOOLS = {
  gitleaks: { about: "Looks for keys in your code and its history", link: "https://github.com/gitleaks/gitleaks" },
  "osv-scanner": { about: "Looks for packages with known flaws", link: "https://github.com/google/osv-scanner" },
  Shannon: { about: "Attacks a test copy of your running app", link: "https://github.com/KeygraphHQ/shannon" },
  Strix: { about: "Attacks a test copy and reads its code", link: "https://github.com/usestrix/strix" },
};
const MOST = 2000; // Files kept per summary, far below what one stored value may hold.

// A guess from the file and the type of key. It only decides the order, never hides anything.
export function likelihood(rule, file) {
  if (SAMPLE.test(file)) return "sample";
  return !NOISY.has(rule) || SETTINGS.test(file) ? "likely" : "unsure";
}

// One entry per file, place and answer. `marks` maps a key's fingerprint to your answer about that exact key,
// so a different key in the same file always shows up again.
export function keyFiles(report, marks = {}) {
  const files = new Map();
  for (const secret of report.secrets) {
    const state = marks[secret.print] ?? null, id = `${secret.current ? "now" : "old"} ${state ?? "open"} ${secret.file}`;
    const file = files.get(id) ?? { id, file: secret.file, current: secret.current, state, count: 0, prints: new Set(), rules: new Map() };
    file.count++;
    file.prints.add(secret.print ?? "");
    file.rules.set(secret.rule, [...file.rules.get(secret.rule) ?? [], { line: secret.line, commit: secret.commit, date: secret.date }]);
    files.set(id, file);
  }
  return [...files.values()].map(({ rules, prints, ...file }) => {
    const guesses = [...rules.keys()].map(rule => likelihood(rule, file.file));
    return { ...file, prints: prints.has("") ? [] : [...prints], kinds: [...rules].map(([rule, spots]) => ({ rule, spots })),
      group: !file.current ? "old" : ["likely", "unsure", "sample"].find(name => guesses.includes(name)) };
  }).sort((a, b) => b.count - a.count || a.file.localeCompare(b.file));
}

// One entry per installed package version, because one update usually settles all of its advisories.
export function packageUpdates(report) {
  const updates = new Map();
  for (const item of report.packages) {
    const id = `${item.package} ${item.version}`;
    const update = updates.get(id) ?? { package: item.package, version: item.version, fix: "", files: new Set(), advisories: new Map() };
    update.files.add(item.file);
    update.fix ||= item.fix ?? "";
    update.advisories.set(item.id, { id: item.id, level: item.level, score: item.score, title: item.title ?? "", fix: item.fix });
    updates.set(id, update);
  }
  return [...updates.values()].map(update => {
    const advisories = [...update.advisories.values()].sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) || Number(b.score) - Number(a.score));
    return { ...update, files: [...update.files], advisories, level: advisories[0].level,
      unfixed: advisories.filter(item => !item.fix).length, known: advisories.some(item => item.fix !== undefined) };
  }).sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) || b.advisories.length - a.advisories.length || a.package.localeCompare(b.package));
}

// The small part of a report that the overview needs. Kept next to the queue, so the overview does not read every report.
export function summarise(report) {
  if (!report?.packages) return { error: report?.error ?? null, finished: null };
  const updates = packageUpdates(report), files = keyFiles(report);
  const pick = (...groups) => files.filter(item => groups.includes(item.group)).slice(0, MOST);
  return {
    finished: report.finished, tools: report.tools ?? {}, error: report.error ?? null, fresh: report.new ?? 0,
    unchecked: !report.scanned_packages, partly: Boolean(report.unresolved?.length),
    critical: updates.filter(item => item.level === "critical").length, high: updates.filter(item => item.level === "high").length,
    worst: [...new Set(updates.filter(item => item.level === "critical").map(item => item.package))].slice(0, 3),
    likely: pick("likely").map(item => ({ file: item.file, prints: item.prints })), less: pick("unsure", "old").map(item => item.prints),
  };
}

// The totals you typed in after reading an attack report. Anything malformed is reported as such, never shown.
export function attackTotals(review) {
  if (review == null) return null;
  const { date, open, resolved } = review;
  const real = typeof date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(date) && Number.isFinite(Date.parse(date)) && new Date(date).toISOString().startsWith(date);
  return real && [open, resolved].every(number => Number.isSafeInteger(number) && number >= 0) ? { date, open, resolved } : { broken: true };
}

const settled = (prints, marks) => prints.length > 0 && prints.every(print => marks[print]);
export function standing(summary, marks = {}) {
  if (!summary?.finished) return { state: summary?.error ? "failed" : "waiting", error: summary?.error ?? null, keys: [], less: 0 };
  const keys = summary.likely.filter(item => !settled(item.prints, marks)).map(item => item.file);
  const state = keys.length ? "keys" : summary.critical ? "critical" : summary.high ? "high" : "clear";
  return { ...summary, state, keys, less: summary.less.filter(prints => !settled(prints, marks)).length };
}
