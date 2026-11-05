# Deploying to Render (free, no card required)

`render.yaml` describes the app as a Render Blueprint. The database is
**not** defined in it - that was the original setup, and Render's own free
Postgres was deleted after hitting its fixed lifetime, with no recovery
possible on the free tier. `DATABASE_URL` now points at a
[Neon](https://neon.tech) project instead, entered directly in Render's
dashboard like every other `sync: false` variable - the app does not care
which Postgres it talks to, and Neon's free tier has no such expiry (it
suspends idle compute, not data). The other real cost of free: the web
service sleeps after 15 minutes with no traffic, and the next request
wakes it in about 30-50 seconds. Fine for "people can test this", not true
24/7 uptime.

## 1. Connect the repo and deploy the Blueprint

1. Go to render.com, sign up (no card needed for the free tier).
2. **New** -> **Blueprint**, connect your GitHub account, pick this repo.
3. Set **Branch** to whichever branch has `render.yaml` on it.
4. Render reads `render.yaml` and proposes the `sentinel` web service it
   describes.
5. Fill in the environment variables marked `sync: false` - entered
   directly in Render's dashboard, never committed to the repo:
   - `DATABASE_URL` - a connection string from a [Neon](https://neon.tech)
     project (free, no card, no expiry - see step 2)
   - `AI_PROVIDER`, `QWEN_API_KEY`, `QWEN_BASE_URL` (or the Anthropic
     equivalents) - same values as your local `.env`
   - `ALLOWED_OPERATORS` - the email(s) allowed to sign in as operator
   - `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`,
     `GITHUB_WEBHOOK_SECRET` - same values as your local `.env`, if you
     want the GitHub integration live on this deployment too
6. Click **Apply**. Render builds the Dockerfile - the first build takes a
   few minutes.

## 2. Apply the schema and create the first operator account

Make a free Neon project, open its **Connect** panel, and copy the full
connection string (it already includes `?sslmode=require` - use it as
given, nothing to assemble by hand). Run, from your own machine:

```bash
cd ~/sentinel
DATABASE_URL="<the connection string from Neon>" npm run migrate
DATABASE_URL="<the connection string from Neon>" npm run analyst -- --create you@example.com --duty operator
```

Then paste the same connection string into `DATABASE_URL` in Render's
dashboard (step 1.5 above), so the deployed app talks to the same
database you just migrated.

## 3. Point GitHub's App at the real URL

Once deployed, Render gives you a URL like
`https://sentinel-xxxx.onrender.com`. On the GitHub App's settings page
(github.com/settings/apps/sentinel-kanaima-audit):

- **Webhook URL** -> `https://sentinel-xxxx.onrender.com/api/webhook`
- **Setup URL** -> `https://sentinel-xxxx.onrender.com/api/github/setup`
- **Homepage URL** -> `https://sentinel-xxxx.onrender.com`

This is the step that finally lets GitHub deliver real webhook events -
the thing `localhost` could never receive.

## Updating the deployment

Render redeploys automatically on every push to the branch it's watching
(configurable in its dashboard). No separate deploy command needed.

## The free-tier limitation, concretely

The first request after 15 minutes of silence will hang for 30-50 seconds
while the service wakes up, then behave normally. If that matters for a
specific demo, open the URL yourself a minute or two beforehand to warm it
up.
