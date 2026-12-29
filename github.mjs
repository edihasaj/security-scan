// The scan container has no GitHub credential. Its requests to github.com come through here, and
// only a read of a listed repository gets one.
const READS = { GET: ["info/refs", "?service=git-upload-pack"], POST: ["git-upload-pack", ""] };

export const secretName = owner => `GITHUB_TOKEN_${owner.toUpperCase().replaceAll("-", "_")}`;

export function repositoryRead(method, address, repos) {
  const url = new URL(address);
  const expected = READS[method];
  if (!expected || url.protocol !== "https:" || url.host !== "github.com" || url.search !== expected[1]) return null;
  return repos.find(repo => url.pathname === `/${repo}.git/${expected[0]}`) ?? null;
}

// Asks GitHub whether a repository is archived. Null means that GitHub did not say.
export async function isArchived(repo, env, send = fetch) {
  const token = env[secretName(repo.split("/")[0])];
  if (!token) return null;
  try {
    const response = await send(`https://api.github.com/repos/${repo}`, { redirect: "manual", signal: AbortSignal.timeout(10_000),
      headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": "security-scan" } });
    if (!response.ok) {
      console.log(`GitHub answered ${response.status} when asked whether ${repo} is archived`);
      return null;
    }
    const { archived } = await response.json();
    return typeof archived === "boolean" ? archived : null;
  } catch { return null; }
}

export async function githubFetch(request, env, repos, send = fetch) {
  const repo = repositoryRead(request.method, request.url, repos);
  if (!repo) return new Response("Not allowed", { status: 403 });
  const token = env[secretName(repo.split("/")[0])];
  if (!token) return new Response("No credential for this owner", { status: 403 });
  const headers = new Headers({ Authorization: `Basic ${btoa(`x-access-token:${token}`)}`, "User-Agent": "git/2 security-scan" });
  for (const name of ["Accept", "Content-Type", "Content-Encoding", "Git-Protocol"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  headers.set("Accept-Encoding", "identity");
  const response = await send(request.url, { method: request.method, headers, redirect: "manual",
    body: request.method === "POST" ? await request.arrayBuffer() : undefined });
  console.log(`GitHub answered ${response.status} to ${request.method} for ${repo}`);
  if (response.status >= 300 && response.status < 400) return new Response("Repository moved. Update its name in targets.json", { status: 404 });
  // The runtime unpacks compressed bodies but keeps their headers, which git cannot read. Pass on only what git needs.
  return new Response(response.body, { status: response.status, headers: {
    "Content-Type": response.headers.get("Content-Type") ?? "application/octet-stream", "Cache-Control": "no-cache" } });
}
