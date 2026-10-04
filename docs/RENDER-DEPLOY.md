# Deploying to Render (free, no card required)

`render.yaml` describes both the app and its Postgres database as a single
Render Blueprint - one provider, one dashboard. Render's own free Postgres
is deleted after a fixed lifetime if the project sits unused for a while;
that tradeoff was accepted on purpose here for one fewer account to manage,
given light, occasional demo traffic. If this ever holds data worth
protecting from that expiry, point `DATABASE_URL` at a provider with a
real permanent free tier instead (Neon is a good one) - the app does not
care which Postgres it talks to. The other real cost of free: the web
service sleeps after 15 minutes with no traffic, and the next request
wakes it in about 30-50 seconds. Fine for "people can test this", not true
24/7 uptime.

## 1. Connect the repo and deploy the Blueprint

1. Go to render.com, sign up (no card needed for the free tier).
2. **New** -> **Blueprint**, connect your GitHub account, pick this repo.
3. Set **Branch** to whichever branch has `render.yaml` on it.
4. Render reads `render.yaml` and proposes both the `sentinel-db` database
   and the `sentinel` web service it describes. `DATABASE_URL` is wired
   automatically from the database - no connection string to copy by hand.
5. Fill in the remaining environment variables marked `sync: false` -
   entered directly in Render's dashboard, never committed to the repo:
   - `AI_PROVIDER`, `QWEN_API_KEY`, `QWEN_BASE_URL` (or the Anthropic
     equivalents) - same values as your local `.env`
   - `ALLOWED_OPERATORS` - the email(s) allowed to sign in as operator
   - `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`,
     `GITHUB_WEBHOOK_SECRET` - same values as your local `.env`, if you
     want the GitHub integration live on this deployment too
6. Click **Apply**. Render provisions the database and builds the
   Dockerfile - the first build takes a few minutes.

## 2. Apply the schema and create the first operator account

Once the database is provisioned, Render's dashboard shows its connection
string under the `sentinel-db` service. Copy it from there (not from this
doc) and run, from your own machine:

```bash
cd ~/sentinel
DATABASE_URL="<the connection string from Render>" npm run migrate
DATABASE_URL="<the connection string from Render>" npm run analyst -- --create you@example.com --duty operator
```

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
