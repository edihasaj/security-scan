# security-scan

A private page that checks all your GitHub repositories for leaked keys and
vulnerable packages, once a month or when you press a button. It runs on your own
Cloudflare account. Beside it, you can attack a throwaway copy of an app with two AI
tools and keep their totals on the same page.

## Set up with your AI agent

Paste this into your AI agent and let it do the setup:

```text
Set me up on security-scan: https://raw.githubusercontent.com/edihasaj/security-scan/main/agent-ready.md
```

Or open the [agent-ready guide](https://raw.githubusercontent.com/edihasaj/security-scan/main/agent-ready.md) directly.

![The overview page, with invented example repositories](docs/page.png)

Four open-source tools do the finding:

| Tool | Finds | Runs | Uses AI |
| --- | --- | --- | --- |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Keys and passwords, in the current files and the whole Git history | By itself, on Cloudflare | No |
| [osv-scanner](https://github.com/google/osv-scanner) | Packages with known vulnerabilities | By itself, on Cloudflare | No |
| [Shannon](https://github.com/KeygraphHQ/shannon) | Flaws it can exploit in a running web app or API | When you start it, on your computer | Yes |
| [Strix](https://github.com/usestrix/strix) | Flaws in source code, a running app, or both | When you start it, on your computer | Yes |

This project adds the page, the queue, the schedule and the isolation around the first two.
Shannon and Strix are separate programs that you install and run yourself. See
[Attack tests](#attack-tests).

## What you see

- **All four tools, side by side.** Each has one card with what it found and when. Until a tool has
  results, its card says so. If no repository has a lockfile to check, the package card shows a
  dash. Shannon and Strix show the date you reviewed each report.
- **The colour is the status:** red when a file may hold a real key, amber when a flaw from an
  attack test is still open or a package has a critical flaw, green when nothing is urgent. Each bar
  is one repository.
- **Keys that look real come first.** Tests, documentation and ordinary code are listed separately.
  The order is a guess from the file and the type of key.
- **Packages become updates.** Instead of a list of advisories, you get the next release that none of
  the known flaws affect.
- **Every finding names its tool.** You see which scanner reported it, its version and its rule.
- **Attack totals are typed in by you.** The Shannon and Strix cards show the numbers you add after
  reading a report. They stay separate from the repository totals, and the page never starts a test.
- **Your answers stick.** Mark a key as replaced or not real and it is settled everywhere it was
  copied. A different key always shows up again, even in the same file and line.
- **Remove what you do not need.** A removed repository leaves the page and every scan. Its results
  and your answers stay, and **Removed** at the bottom of the page restores it.

- **Archived repositories are skipped.** The scan asks GitHub just before each repository. An archived one
  stays in the total, but its findings no longer count. It is listed under **Archived on GitHub** with
  its last results. A real key in it still works, so replace it there too. An unarchived repository is scanned again by itself.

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

The scan does not attack running apps, find flaws in your logic or check cloud settings.
[Attack tests](#attack-tests) cover part of that, but the page never starts them.
gitleaks skips some paths, such as `node_modules`, vendored code and lockfiles, does not open
archives, and obeys an inline `gitleaks:allow` comment.

Packages are checked most reliably from a lockfile. For `requirements.txt` and `pom.xml`, indirect
packages are looked up online, and the page says so when that fails.

Some fixes never reach the package registry, so the advisory names no fixed version. If it names the
last range known to be affected and the installed release is past that range, the flaw is left out.
SheetJS (`xlsx`) from its own download site is the usual case.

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

## Attack tests

Shannon and Strix are AI agents that try real attacks. Both need Docker and access to an AI model,
which may cost money. Some providers block security testing until they approve your account.

> [!WARNING]
> Test only apps you own or have written permission to attack, and never production. These tools can
> create users and change or delete data. Use a throwaway copy of the app with fake data.

1. Start the copy on your computer, for example on port 3000.
2. Clone its code into a new folder. Strix can edit the folder you give it, so do not use your
   working copy.

   ```bash
   git clone https://github.com/acme/shop-api.git /tmp/shop-api
   ```

3. Run one tool at a time. From inside Docker, your computer is `host.docker.internal`.

   **Shannon** needs the code and the running app. Choose the AI model in `setup`.

   ```bash
   npx @keygraph/shannon@latest setup
   npx @keygraph/shannon@latest start --follow \
     -u http://host.docker.internal:3000 -r /tmp/shop-api -o ./shannon-report
   ```

   **Strix** also works with the code alone: leave out the second `--target`.
   [Install it and choose the AI model](https://docs.strix.ai/quickstart) first. `--max-budget` is a
   limit in US dollars, based on estimated cost.

   ```bash
   strix -n --scan-mode standard --max-budget 20 \
     --target /tmp/shop-api --target http://host.docker.internal:3000
   ```

4. Check each finding yourself, because an AI report can be wrong. Then delete the copy and its data.

To show the totals on the page, add `reviews` beside `groups` in your private `targets.json` and
redeploy:

```json
"reviews": {
  "shannon": { "date": "2026-12-23", "open": 2, "resolved": 3 },
  "strix": { "date": "2026-12-23", "open": 1, "resolved": 0 }
}
```

`date` is the day you reviewed the report. The page does not import reports or update these numbers
by itself. Keep the reports private, because they describe how to break into your app.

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
checksums, when the container is built. Shannon (AGPL-3.0) and Strix (Apache-2.0) are not included;
you install them yourself. The typeface is [Archivo](public/archivo-license.txt)
(SIL Open Font License).
