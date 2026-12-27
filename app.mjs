import { signedIn } from "./access.mjs";
import { details, message, overview } from "./page.mjs";

const HEADERS = {
  "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff",
  "Strict-Transport-Security": "max-age=31536000",
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
};
const html = (body, status = 200, extra = {}) => new Response(body, { status, headers: { ...HEADERS, ...extra } });

// `groups` maps a platform to its repositories; `queue` offers status() and add(repos); `reports` offers get(repo).
export async function handle(request, env, groups, queue, reports, allowed = signedIn) {
  const repos = Object.values(groups).flat();
  if (!await allowed(request, env)) return html(message("Not allowed", "Sign in with the owner's account."), 403);
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/")
    return html(overview(groups, new Map(await Promise.all(repos.map(async repo => [repo, await reports.get(repo)]))), await queue.status()));
  if (request.method === "GET" && url.pathname.startsWith("/r/")) {
    const repo = repos.find(name => url.pathname === `/r/${encodeURIComponent(name)}`);
    if (repo) return html(details(repo, await reports.get(repo)));
  }
  if (request.method === "POST" && url.pathname === "/scan") {
    if (request.headers.get("Origin") !== env.CF_ACCESS_ORIGIN) return html(message("Refused", "This request came from another site."), 400);
    const repo = String((await request.formData().catch(() => null))?.get("repo") ?? "?");
    if (repo && !repos.includes(repo)) return html(message("Refused", "That repository is not on the list."), 400);
    await queue.add(repo ? [repo] : repos);
    return html("", 303, { Location: "/" });
  }
  return html(message("Not found", "There is no such page."), 404);
}
