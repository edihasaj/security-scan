# security-scan

A private page that checks all your GitHub repositories for leaked keys and
vulnerable packages, once a month or when you press a button. It runs on your own
Cloudflare account.

![The overview page, with invented example repositories](docs/page.png)

The finding is done by two open-source tools: [gitleaks](https://github.com/gitleaks/gitleaks)
for secrets, in the current files and the whole Git history, and
[osv-scanner](https://github.com/google/osv-scanner) for packages with known
vulnerabilities. This project adds the page, the queue, the schedule and the
isolation around them. It uses no AI.

## What you see

- **The colour is the status:** red when a file may hold a real key, amber when a package has a
  critical flaw, green when nothing is urgent. Each bar is one repository.
- **Keys that look real come first.** Tests, documentation and ordinary code are listed separately.
  The order is a guess from the file and the type of key.
- **Packages become updates.** Instead of a list of advisories, you get the next release that none of
  the known flaws affect.
- **Every finding names its tool.** You see which scanner reported it, its version and its rule.
- **Attack tests** links to read-only summaries of external Shannon and Strix reports.
  Until you add a summary, the page says “No report yet”. These counts stay separate
  from the repository totals and never start a test.
- **Your answers stick.** Mark a key as replaced or not real and it is settled everywhere it was
  copied. A different key always shows up again, even in the same file and line.
- **Remove what you do not need.** A removed repository leaves the page and every scan. Its results
  and your answers stay, and **Removed** at the bottom of the page restores it.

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
- **It can reach only** GitHub, `api.osv.dev`, PyPI and Google's Maven Central mirror.
- **Scanned code is never run**, and a repository's own scanner settings are ignored.
- **Secret values are never stored.** Reports hold the file, line, type and a fingerprint, made with
  a random key that stays in the Worker.
- **The page fails closed.** The Worker checks the Cloudflare Access token and your email
  itself, so without a working Access setup nobody gets in.

## What it does not do

It does not attack running apps, find flaws in your logic or check cloud settings.
gitleaks skips some paths, such as `node_modules`, vendored code and lockfiles, does not open
archives, and obeys an inline `gitleaks:allow` comment.

Packages are checked most reliably from a lockfile. For `requirements.txt` and `pom.xml`, indirect
packages are looked up online, and the page says so when that fails.

Many "possible secrets" are test values, so each one needs a human look. A clean
result does not prove that an app is safe.

If it finds a real key, replace the key. Deleting it from the code leaves it in the history.

## Set it up

You need Node 22.19 or newer, Python 3.11 or newer, Docker, and a Cloudflare account on the Workers Paid plan,
which Containers require.

1. Copy the settings. Git ignores your copies.

   ```bash
   npm ci
   cp targets.example.json targets.json
   cp wrangler.example.jsonc wrangler.jsonc
   ```

2. List your repositories in `targets.json`. In `wrangler.jsonc`, set your account ID,
   your email in `OWNER_EMAILS` (commas between several), and your `workers.dev` address
   without a slash at the end.

3. Create the bucket and deploy. The page refuses everyone at this point.

   ```bash
   npx wrangler login
   npx wrangler r2 bucket create security-scan-reports --jurisdiction eu
   npm run deploy
   ```

4. In the Cloudflare dashboard, open the Worker's **Settings → Domains & Routes** and enable
   Cloudflare Access for the `workers.dev` address. Edit its policy so it allows only your
   email. Put the application's audience tag and your team domain in `wrangler.jsonc`,
   then run `npm run deploy` again.

5. For each GitHub owner, create a
   [fine-grained token](https://github.com/settings/personal-access-tokens/new) with
   **Contents: Read-only** and store it. The name is `GITHUB_TOKEN_` plus the owner in
   capitals, with dashes as underscores.

   ```bash
   npx wrangler secret put GITHUB_TOKEN_ACME
   ```

Open the page and press **Scan everything**. The schedule is the `crons` line in `wrangler.jsonc`.

Reports, the queue and the container use Cloudflare's EU jurisdiction. To change that before the
first deploy, remove `constraints` and the bucket's `jurisdiction` in `wrangler.jsonc`, the two
`.jurisdiction("eu")` calls in `worker.mjs`, and `--jurisdiction eu` in step 3.

### Optional external summaries

To show the latest reviewed totals, add a top-level `reviews` object beside `groups`
in your private `targets.json` and redeploy. For example, use
`"reviews": { "shannon": { "date": "2026-12-23", "open": 2, "resolved": 3 } }`.
The same fields work for `strix`. Use the review date (YYYY-MM-DD) and nonnegative
whole numbers. Keep raw reports and sensitive details out of this file. The page
does not import reports or update these counts automatically.

## Develop

`npm test` runs the Worker and scanner tests, and `npm run preview` shows the pages with invented
results. Neither needs a Cloudflare account.

| File | Job |
| --- | --- |
| `worker.mjs` | Cloudflare bindings, the container and the schedule |
| `queue.mjs` | One scan at a time, with retries |
| `desk.mjs` | Your answers and a short summary of each report |
| `model.mjs` | What counts as urgent |
| `page.mjs`, `public/` | The pages |
| `container/` | The scan itself |

## Licence

[MIT](LICENSE). gitleaks (MIT) and osv-scanner (Apache-2.0) are downloaded, with pinned
checksums, when the container is built. The typeface is [Archivo](public/archivo-license.txt)
(SIL Open Font License).
