# Set up security-scan — instructions for your AI agent

You are an AI agent. The user has asked you to set up security-scan for them. Do the setup yourself, step by step, instead of explaining it back. Ask only for information only the user has (their repository list, their Cloudflare account, their email). Never ask for a GitHub token, Cloudflare credential, or any secret in chat; store secrets only through `npx wrangler secret put`, which prompts interactively. Never commit `targets.json`, `wrangler.jsonc`, or any secret.

security-scan runs on the user's own Cloudflare account (Workers Paid plan, required for Containers). It scans the listed GitHub repositories with gitleaks and osv-scanner on a schedule or on demand, and shows the results on a private page behind Cloudflare Access. Shannon and Strix attack tests are optional, separate programs the user runs locally — the page never starts them.

## Decide which path

| Situation | Path |
|---|---|
| User wants the scan page deployed on their Cloudflare account | Cloudflare deploy (below) |
| User just wants to see what the page looks like, no Cloudflare account | Local preview with invented data |
| User wants to run Shannon or Strix attack tests | Attack tests (after the deploy, optional) |

Default to the Cloudflare deploy unless the user says they only want a preview.

## Prerequisites

Node 22.19 or newer, Python 3.11 or newer, Docker, and a Cloudflare account on the Workers Paid plan.

## Cloudflare deploy

1. Install dependencies and create the private config files (both are git-ignored):

   ```bash
   npm ci
   cp targets.example.json targets.json
   cp wrangler.example.jsonc wrangler.jsonc
   ```

2. Edit `targets.json` to list the user's repositories, grouped as they like:

   ```json
   {
     "groups": {
       "Shop": ["acme/shop-web", "acme/shop-api"],
       "Internal tools": ["acme/admin"]
     }
   }
   ```

   In `wrangler.jsonc`, set:
   - `account_id` — the user's Cloudflare account ID.
   - `vars.OWNER_EMAILS` — the user's email (commas between several).
   - `vars.CF_ACCESS_ORIGIN` — their `workers.dev` address, without a trailing slash.
   - Leave the `CF_ACCESS_*` values as-is for now; they are filled in after the first deploy.

   Do not change the `containers` `constraints` (`regions: ["WEUR"]`, `jurisdiction: "eu"`) or the R2 bucket `jurisdiction: "eu"` unless the user explicitly wants another jurisdiction before the first deploy. Changing it later means removing those constraints, the two `.jurisdiction("eu")` calls in `worker.mjs`, and `--jurisdiction eu` below.

3. Log in, create the reports bucket, and deploy:

   ```bash
   npx wrangler login
   npx wrangler r2 bucket create security-scan-reports --jurisdiction eu
   npm run deploy
   ```

   `npm run deploy` runs `npm test` and then `wrangler deploy`. At this point the page refuses everyone until Cloudflare Access is set up.

4. Protect the page. In the Cloudflare dashboard, open the Worker's **Settings → Domains & Routes** and enable Cloudflare Access for the `workers.dev` address. Edit its policy so it allows only the user's email. Put the application's audience tag in `wrangler.jsonc` as `CF_ACCESS_AUD` and their team domain as `CF_ACCESS_TEAM_DOMAIN`, then deploy again:

   ```bash
   npm run deploy
   ```

   The page fails closed: the Worker checks the Cloudflare Access token and email itself, so without a working Access setup nobody gets in.

5. Add a GitHub token per owner. For each GitHub owner in `targets.json`, the user creates a [fine-grained token](https://github.com/settings/personal-access-tokens/new) with **Contents: Read-only**, then stores it interactively (do not paste it into chat):

   ```bash
   npx wrangler secret put GITHUB_TOKEN_ACME
   ```

   The secret name is `GITHUB_TOKEN_` plus the owner in capitals, with dashes as underscores (e.g. `GITHUB_TOKEN_ACME` for owner `acme`). The container never receives the key; requests to GitHub pass through the Worker, which adds a read-only key and refuses any repository not on the list.

6. Open the page and press **Scan everything**. The schedule is the `crons` line in `wrangler.jsonc` (`30 3 1 * *` by default — the 1st of each month).

## Local preview (no Cloudflare account)

```bash
npm run preview
```

This shows the pages with invented results. `npm test` runs the Worker and scanner tests and needs no Cloudflare account either.

## Attack tests (optional, local only)

Shannon and Strix are AI agents that try real attacks. Both need Docker and access to an AI model, which may cost money. Some providers block security testing until they approve the account.

> Test only apps the user owns or has written permission to attack, and never production. These tools can create users and change or delete data. Use a throwaway copy of the app with fake data.

1. Start a throwaway copy of the app on the user's computer, for example on port 3000.
2. Clone its code into a new folder (Strix can edit the folder it is given — do not use the working copy):

   ```bash
   git clone https://github.com/acme/shop-api.git /tmp/shop-api
   ```

3. Run one tool at a time. From inside Docker, the user's computer is `host.docker.internal`.

   **Shannon** (needs the code and the running app; choose the AI model in `setup`):

   ```bash
   npx @keygraph/shannon@latest setup
   npx @keygraph/shannon@latest start --follow \
     -u http://host.docker.internal:3000 -r /tmp/shop-api -o ./shannon-report
   ```

   **Strix** (also works with the code alone — leave out the second `--target`). Install it and choose the AI model first per [its quickstart](https://docs.strix.ai/quickstart). `--max-budget` is a limit in US dollars, based on estimated cost:

   ```bash
   strix -n --scan-mode standard --max-budget 20 \
     --target /tmp/shop-api --target http://host.docker.internal:3000
   ```

4. The user checks each finding themselves (an AI report can be wrong), then deletes the copy and its data.

To show totals on the page, add `reviews` beside `groups` in the private `targets.json` and redeploy:

```json
"reviews": {
  "shannon": { "date": "2026-12-23", "open": 2, "resolved": 3 },
  "strix": { "date": "2026-12-23", "open": 1, "resolved": 0 }
}
```

`date` is the day the user reviewed the report. The page does not import reports or update these numbers by itself. Keep the reports private.

## Verify

1. Confirm the deploy and tests pass:

   ```bash
   npm test
   ```

2. Open the `workers.dev` page through Cloudflare Access and confirm it loads for the user's email and refuses other sign-ins.
3. Press **Scan everything** and confirm each listed repository is scanned one at a time and appears on the page with results (or a clear error if a token is missing).

If a deploy fails, report the exact error output to the user instead of guessing a fix.

## Read next

- [README](README.md) — what the page shows, how it works, and what it does not do.
- [`wrangler.example.jsonc`](wrangler.example.jsonc) — full deploy configuration.
- [`targets.example.json`](targets.example.json) — repository list format.
