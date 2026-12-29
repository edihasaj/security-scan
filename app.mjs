import { signedIn } from "./access.mjs";
import { details, message, overview } from "./page.mjs";

const FILES = new Set(["/style.css", "/app.js", "/icon.svg", "/archivo.woff2"]);
const HEADERS = {
  "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff",
  "Strict-Transport-Security": "max-age=31536000",
  "Content-Security-Policy": "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
};
const html = (body, status = 200, extra = {}) => new Response(body, { status, headers: { ...HEADERS, ...extra } });
const go = place => html("", 303, { Location: place });

// `groups` maps a platform to its repositories. `queue` offers overview, repository, add, mark, remove and restore.
export async function handle(request, env, groups, queue, allowed = signedIn) {
  if (!await allowed(request, env)) return html(message("Not allowed", "Sign in with the owner's account."), 403);
  const repos = Object.values(groups).flat(), url = new URL(request.url);
  if (request.method === "GET") {
    if (FILES.has(url.pathname)) return env.ASSETS.fetch(request);
    if (url.pathname === "/") return html(overview(groups, await queue.overview(repos), url.searchParams.get("removed")));
    const repo = repos.find(name => url.pathname === `/r/${encodeURIComponent(name)}`);
    if (repo) {
      const { report, marks, status, removed, archived } = await queue.repository(repo);
      return html(details(repo, report, marks, status, removed, archived));
    }
  }
  if (request.method === "POST" && ["/scan", "/mark", "/remove", "/restore"].includes(url.pathname)) {
    if (request.headers.get("Origin") !== env.CF_ACCESS_ORIGIN) return html(message("Refused", "This request came from another site."), 400);
    const form = await request.formData().catch(() => new FormData());
    const repo = String(form.get("repo") ?? "?"), everything = url.pathname === "/scan" && !repo;
    if (!everything && !repos.includes(repo)) return html(message("Refused", "That repository is not on the list."), 400);
    const page = `/r/${encodeURIComponent(repo)}`;
    if (url.pathname === "/scan") {
      await queue.add(everything ? repos : [repo]);
      return go(form.get("back") ? page : "/");
    }
    if (url.pathname === "/remove") {
      await queue.remove(repo);
      return go(`/?removed=${encodeURIComponent(repo)}`);
    }
    if (url.pathname === "/restore") {
      await queue.restore(repo);
      return go(form.get("back") ? page : "/");
    }
    const state = String(form.get("state"));
    if (!["open", "replaced", "harmless"].includes(state)) return html(message("Refused", "That is not a possible answer."), 400);
    return await queue.mark(repo, String(form.get("keys") ?? "").split(" ").filter(Boolean), state) ? go(page) : html(message("Out of date", "A newer scan has replaced these results. Open the repository again."), 409);
  }
  return html(message("Not found", "There is no such page."), 404);
}
