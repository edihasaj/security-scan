import { summarise } from "./model.mjs";

const SUMMARY = "summary2:"; // Raise the number when summarise() changes.
const MARK = "mark:";

// Remembers your answers about found keys and a short summary of each report. Shares storage with the queue.
export class Desk {
  constructor(storage, reports) { Object.assign(this, { storage, reports }); }
  // Makes key fingerprints useless to anyone who only has the reports.
  async salt() {
    let salt = await this.storage.get("salt");
    if (!salt) await this.storage.put("salt", salt = crypto.randomUUID() + crypto.randomUUID());
    return salt;
  }
  get(repo) { return this.reports.get(repo); }
  async save(repo, report, keep) {
    await this.reports.save(repo, report, keep);
    await this.storage.put(SUMMARY + repo, summarise(report));
  }
  async all(prefix) {
    return Object.fromEntries([...await this.storage.list({ prefix })].map(([key, value]) => [key.slice(prefix.length), value]));
  }
  async overview(repos) {
    const summaries = await this.all(SUMMARY);
    await Promise.all(repos.filter(repo => !summaries[repo]).map(async repo => {
      const report = await this.reports.get(repo);
      if (!report) return;
      // A scan may have finished while the old report was being read.
      summaries[repo] = await this.storage.get(SUMMARY + repo) ?? summarise(report);
      await this.storage.put(SUMMARY + repo, summaries[repo]);
    }));
    return { summaries, marks: await this.all(MARK) };
  }
  async repository(repo) { return { report: await this.reports.get(repo), marks: await this.all(MARK) }; }
  // Settles exactly the keys that were on the page you answered from.
  async mark(repo, prints, state) {
    const known = new Set((await this.reports.get(repo))?.secrets?.map(secret => secret.print).filter(Boolean));
    if (!prints.length || !prints.every(print => known.has(print))) return false;
    for (const print of prints) await (state === "open" ? this.storage.delete(MARK + print) : this.storage.put(MARK + print, state));
    return true;
  }
}
