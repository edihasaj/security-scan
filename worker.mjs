import { Container } from "@cloudflare/containers";
import { DurableObject } from "cloudflare:workers";
import { handle } from "./app.mjs";
import { Desk } from "./desk.mjs";
import { githubFetch, isArchived } from "./github.mjs";
import { Queue, slug } from "./queue.mjs";
import targets from "./targets.json";

const repos = Object.values(targets.groups).flat();

export { ContainerProxy } from "@cloudflare/containers";

export class Scanner extends Container {
  defaultPort = 8080;
  sleepAfter = "10m";
  enableInternet = false;
  interceptHttps = true;
  allowedHosts = ["github.com", "api.osv.dev", "maven-central.storage-download.googleapis.com", "pypi.org", "files.pythonhosted.org"];

  async begin(repo, salt) {
    await this.startAndWaitForPorts({ cancellationOptions: { instanceGetTimeoutMS: 120_000, portReadyTimeoutMS: 60_000 } });
    const response = await this.containerFetch(new Request("http://container/", { method: "POST", body: JSON.stringify({ repo, salt }) }));
    if (response.status !== 202) throw new Error("The scan was not accepted");
  }
  async result() {
    if (!this.ctx.container?.running) return { state: "idle" };
    const response = await this.containerFetch(new Request("http://container/", { signal: AbortSignal.timeout(20_000) }));
    if (!response.ok) throw new Error("The scan container did not answer");
    return response.json();
  }
  async end() {
    if (this.ctx.container?.running) await this.destroy();
  }
}
// Assigned, not a static field: the library registers this through a setter, which a field silently skips.
// GitHub would then be reached directly, without a key and without the repository check.
Scanner.outboundByHost = { "github.com": (request, env) => githubFetch(request, env, repos) };

const reportStore = bucket => ({
  get: async repo => (await bucket.get(`reports/${slug(repo)}.json`))?.json() ?? null,
  save: async (repo, report, keep) => {
    const body = JSON.stringify(report);
    if (keep) await bucket.put(`history/${slug(repo)}/${report.finished.replaceAll(":", "")}.json`, body);
    await bucket.put(`reports/${slug(repo)}.json`, body);
  },
});

export class ScanQueue extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    const scanner = env.SCANNER.jurisdiction("eu").getByName("one");
    this.desk = new Desk(ctx.storage, reportStore(env.REPORTS));
    this.queue = new Queue(ctx.storage, this.desk,
      { archived: repo => isArchived(repo, env), start: async repo => scanner.begin(repo, await this.desk.salt()), result: () => scanner.result(), stop: () => scanner.end() });
  }
  async overview(repos) { return { ...await this.desk.overview(repos), status: await this.queue.status(), removed: await this.queue.removed(), archived: await this.queue.archived(), reviews: targets.reviews }; }
  async repository(repo) { return { ...await this.desk.repository(repo), status: await this.queue.status(), removed: (await this.queue.removed())[repo] ?? null, archived: (await this.queue.archived())[repo] ?? null }; }
  mark(repo, prints, state) { return this.desk.mark(repo, prints, state); }
  add(repos) { return this.queue.add(repos); }
  remove(repo) { return this.queue.remove(repo); }
  restore(repo) { return this.queue.restore(repo); }
  alarm() { return this.queue.tick(); }
}

const queue = env => env.QUEUE.jurisdiction("eu").getByName("one");
export default {
  fetch: (request, env) => handle(request, env, targets.groups, queue(env)),
  scheduled: (_event, env) => queue(env).add(repos),
};
