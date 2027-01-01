// Cloudflare Access already asks visitors to sign in. The Worker checks its signed token again,
// so a missing or misconfigured Access application locks everyone out instead of letting everyone in.
const cache = new Map();
const decode = value => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), letter => letter.charCodeAt(0));
const json = part => JSON.parse(new TextDecoder().decode(decode(part)));

async function signingKeys(domain) {
  const cached = cache.get(domain);
  if (cached?.expires > Date.now()) return cached.keys;
  const response = await fetch(`https://${domain}/cdn-cgi/access/certs`);
  if (!response.ok) throw new Error("Access did not return its keys");
  const { keys } = await response.json();
  cache.set(domain, { keys, expires: Date.now() + 300_000 });
  return keys;
}

async function validToken(token, domain, audience, owners) {
  const [head, body, signature, ...rest] = token.split(".");
  if (!signature || rest.length) return false;
  const header = json(head), claims = json(body), now = Date.now() / 1000;
  if (header.alg !== "RS256" || claims.iss !== `https://${domain}` || ![claims.aud].flat().includes(audience)) return false;
  if (!Number.isFinite(claims.exp) || claims.exp <= now || (claims.nbf && claims.nbf > now)) return false;
  if (!owners.includes(String(claims.email).toLowerCase())) return false;
  const jwk = (await signingKeys(domain)).find(key => key.kid === header.kid);
  if (!jwk) return false;
  const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("jwk", jwk, algorithm, false, ["verify"]);
  return crypto.subtle.verify(algorithm.name, key, decode(signature), new TextEncoder().encode(`${head}.${body}`));
}

export async function signedIn(request, env) {
  const { CF_ACCESS_TEAM_DOMAIN: domain, CF_ACCESS_AUD: audience, CF_ACCESS_ORIGIN: origin, OWNER_EMAILS = "" } = env;
  const owners = OWNER_EMAILS.toLowerCase().split(",").map(email => email.trim()).filter(Boolean);
  if (!owners.length || !audience || !origin || !/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(domain ?? "")) return false;
  if (new URL(request.url).origin !== origin) return false;
  const sender = request.headers.get("Origin");
  if (sender !== null && sender !== origin) return false;
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) return false;
  try { return await validToken(token, domain, audience, owners); }
  catch { return false; }
}
