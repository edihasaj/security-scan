# security-scan

A small private page that checks all your GitHub repositories for leaked keys and
vulnerable packages, once a month or when you press a button. It runs on your own
Cloudflare account.

![The overview page, with invented example repositories](docs/page.png)

The finding is done by two open-source tools: [gitleaks](https://github.com/gitleaks/gitleaks)
for secrets, in the current files and the whole Git history, and
[osv-scanner](https://github.com/google/osv-scanner) for packages with known
vulnerabilities. This project adds the page, the queue, the schedule and the
isolation around them. It uses no AI.

## How it works

```text
Scan button, or the 1st of each month
        │
        ▼
Worker + queue ── one repository at a time ──▶ container, stopped when the queue is empty
        ▲                                        │ git clone, gitleaks, osv-scanner
        │ adds the GitHub key, only for          │
        └── a read of a listed repository ◀──────┘        reports ──▶ private R2 bucket
```

- **The container never gets a GitHub key.** Its requests to GitHub pass through the
  Worker, which adds a read-only key and refuses any repository not on your list.
- **It can reach three hosts only:** GitHub, `api.osv.dev` and `api.deps.dev`.
- **Scanned code is never run**, and a repository's own scanner settings are ignored,
  so it cannot hide its findings. An inline `gitleaks:allow` comment still silences one line.
- **Secret values are never stored.** Reports hold the file, line and type.
- **The page fails closed.** The Worker checks the Cloudflare Access token itself, so
  without a working Access application nobody gets in.

## What it does not do

It does not attack running apps, find flaws in your logic or check cloud settings.
Many "possible secrets" are test values, so each one needs a human look. A clean
result does not prove that an app is safe.

If it finds a real key, replace the key. Deleting it from the code leaves it in the history.

## Set it up

You need Node 22 or newer, Python 3, Docker, and a Cloudflare account on the Workers Paid plan,
which Containers require.

1. Copy the settings. Git ignores your copies.

   ```bash
   npm ci
   cp targets.example.json targets.json
   cp wrangler.example.jsonc wrangler.jsonc
   ```

2. List your repositories in `targets.json`, and put your account ID and `workers.dev`
   address in `wrangler.jsonc`.

3. Create the bucket and deploy. The page refuses everyone at this point.

   ```bash
   npx wrangler login
   npx wrangler r2 bucket create security-scan-reports --jurisdiction eu
   npm run deploy
   ```

4. In Cloudflare Zero Trust, add a self-hosted Access application for the page's address
   that allows only your email. Put its audience tag and your team domain in
   `wrangler.jsonc`, then run `npm run deploy` again.

5. For each GitHub owner, create a
   [fine-grained token](https://github.com/settings/personal-access-tokens/new) with
   **Contents: Read-only** and store it. The name is `GITHUB_TOKEN_` plus the owner in
   capitals, with dashes as underscores.

   ```bash
   npx wrangler secret put GITHUB_TOKEN_ACME
   ```

Open the page and press **Scan everything**. The schedule is the `crons` line in `wrangler.jsonc`.

Data stays in Cloudflare's EU jurisdiction. To change that, remove `jurisdiction` in
`wrangler.jsonc` and the two `.jurisdiction("eu")` calls in `worker.mjs` before the first deploy.

## Develop

`npm test` runs the Worker and scanner tests. They need no Cloudflare account.

## Licence

[MIT](LICENSE). gitleaks (MIT) and osv-scanner (Apache-2.0) are downloaded, with pinned
checksums, when the container is built.
