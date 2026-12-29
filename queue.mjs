// One repository at a time. State lives in durable storage, so a restart picks up where it stopped.
export const POLL_MS = 10_000;
export const LIMIT_MS = 40 * 60_000;
const ATTEMPTS = 2;
const LOST_POLLS = 6;
const MAX_ERRORS = 5;
export const PAUSE_MS = 90_000; // A container that is being replaced or moved needs a moment.
const STARTS = 5;
const SAFETY_MS = 5 * 60_000;
const REMOVED = "removed:"; // Followed by a repository, holds when you removed it.
const ARCHIVED = "archived:"; // Followed by a repository, holds when a scan first skipped it.

export const slug = repo => repo.replace("/", "__");
const fingerprints = (report, exact) => new Set([
  ...report.packages.map(item => JSON.stringify(["package", item.package, item.id, item.file])),
  ...report.secrets.map(item => JSON.stringify(["secret", item.rule, item.file, exact ? item.print : ""])),
]);

export class Queue {
  constructor(storage, reports, scanner, clock = Date.now) {
    Object.assign(this, { storage, reports, scanner, clock });
  }
  async status() {
    return { waiting: await this.storage.get("waiting") ?? [], running: await this.storage.get("running") ?? null };
  }
  async listed(prefix) {
    return Object.fromEntries([...await this.storage.list({ prefix })].map(([key, value]) => [key.slice(prefix.length), value]));
  }
  removed() { return this.listed(REMOVED); }
  archived() { return this.listed(ARCHIVED); }
  // Skips the repository from now on. A scan that is already running may finish. Reports and answers stay.
  async remove(repo) {
    const { waiting } = await this.status();
    await this.storage.put({ [REMOVED + repo]: new Date(this.clock()).toISOString(), waiting: waiting.filter(name => name !== repo) });
  }
  async restore(repo) { await this.storage.delete(REMOVED + repo); }
  async add(repos) {
    const { waiting, running } = await this.status();
    const known = new Set([...waiting, running?.repo, ...Object.keys(await this.removed())]);
    const added = repos.filter(repo => !known.has(repo));
    if (added.length) await this.storage.put("waiting", [...waiting, ...added]);
    // Also revives a queue whose alarm was lost after repeated platform errors.
    if (await this.storage.getAlarm() === null) await this.storage.setAlarm(this.clock());
  }
  async tick() {
    // Replaced below. If this tick dies halfway, the queue still wakes up and carries on.
    await this.storage.setAlarm(this.clock() + SAFETY_MS);
    const { waiting, running } = await this.status();
    try {
      if (running) await this.check(running);
      else if (waiting.length) await this.next(waiting[0]);
    } catch (error) {
      await this.stumble();
      throw error;
    }
    const after = await this.status();
    if (after.running) await this.storage.setAlarm(this.clock() + POLL_MS);
    else if (after.waiting.length) await this.storage.setAlarm(this.clock());
    else {
      await this.scanner.stop();
      // Someone may have asked for a scan while the container was stopping.
      if ((await this.status()).waiting.length) await this.storage.setAlarm(this.clock());
      else await this.storage.deleteAlarm();
    }
  }
  // An error that never goes away must not keep the container running and block the other repositories.
  async stumble() {
    const { running } = await this.status();
    if (!running) return;
    const errors = (running.errors ?? 0) + 1;
    if (errors < MAX_ERRORS) return this.storage.put("running", { ...running, errors });
    console.error(`Gave up on ${running.repo} after ${errors} errors`);
    await this.storage.delete("running");
    await this.scanner.stop();
  }
  // Skips a repository that is archived on GitHub. It asks before every scan, so an unarchived one is scanned again.
  async next(repo) {
    const said = await this.scanner.archived(repo), known = await this.storage.get(ARCHIVED + repo);
    const { waiting } = await this.status();
    if (waiting[0] !== repo) return; // You removed it while GitHub was answering.
    if (said ?? Boolean(known)) return this.storage.put({ [ARCHIVED + repo]: known ?? new Date(this.clock()).toISOString(), waiting: waiting.slice(1) });
    if (known) await this.storage.delete(ARCHIVED + repo);
    await this.begin({ repo, attempt: 1 }, waiting.slice(1));
  }
  async begin(job, waiting) {
    const running = { ...job, since: this.clock() };
    await this.storage.put({ running, ...(waiting ? { waiting } : {}) });
    await this.launch(running);
  }
  async launch(running) {
    try { await this.scanner.start(running.repo); }
    catch {
      const starts = (running.starts ?? 0) + 1;
      if (starts >= STARTS) return this.fail(running, "the scan container did not start");
      await this.storage.put("running", { ...running, starts, startAt: this.clock() + PAUSE_MS });
    }
  }
  async check(running) {
    if (running.startAt) {
      if (this.clock() < running.startAt) return;
      const { startAt, ...job } = running;
      const again = { ...job, since: this.clock() };
      await this.storage.put("running", again);
      return this.launch(again);
    }
    let job;
    try { job = await this.scanner.result(); }
    catch { job = null; }
    const mine = job?.repo === running.repo;
    if (mine && job.state === "done") return this.finish(running, job.report);
    if (mine && job.state === "failed") return this.retry(running, job.error);
    if (this.clock() - running.since > LIMIT_MS) return this.retry(running, "the scan took too long");
    if (mine && job.state === "running") return running.lost ? this.storage.put("running", { ...running, lost: 0 }) : undefined;
    // One slow answer from a busy container is not a reason to throw its work away.
    const lost = (running.lost ?? 0) + 1;
    if (!job && lost < LOST_POLLS) return this.storage.put("running", { ...running, lost });
    return this.retry(running, "the scan container stopped");
  }
  async retry(running, reason) {
    if (running.attempt >= ATTEMPTS) return this.fail(running, reason);
    await this.scanner.stop();
    const next = { repo: running.repo, attempt: running.attempt + 1, since: this.clock() };
    await this.storage.put("running", next);
    await this.launch(next);
  }
  async finish(running, report) {
    const previous = await this.reports.get(running.repo);
    const exact = Boolean(previous?.secrets?.every(item => item.print)); // Reports from before fingerprints existed have none.
    const old = previous?.packages ? fingerprints(previous, exact) : null;
    const fresh = old ? [...fingerprints(report, exact)].filter(item => !old.has(item)).length : null;
    await this.reports.save(running.repo, { ...report, new: fresh }, true);
    await this.storage.delete("running");
  }
  async fail(running, reason) {
    // Keep the last good findings visible, clearly marked as not refreshed.
    const previous = await this.reports.get(running.repo) ?? { repo: running.repo };
    await this.reports.save(running.repo, { ...previous, error: String(reason).slice(0, 200) }, false);
    await this.storage.delete("running");
    await this.scanner.stop();
  }
}
