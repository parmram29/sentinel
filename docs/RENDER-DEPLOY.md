# Deploying to Render (free, no card required)

Pairs `render.yaml` (the app) with Neon (a separate free Postgres provider,
since Render's own free database has a fixed lifetime and gets deleted -
wrong for data worth keeping). Both free tiers here require no payment
method. The real cost of free: Render's free web service sleeps after 15
minutes with no traffic, and the next request wakes it in about 30-50
seconds. Fine for "people can test this", not true 24/7 uptime.

## 1. Create the database (Neon)

1. Go to neon.tech, sign up (no card needed for the free tier).
2. Create a project. Any region is fine - pick one close to you.
3. On the project dashboard, copy the **connection string** it gives you
   (starts `postgresql://...`). That is your `DATABASE_URL`.

## 2. Apply the schema

From your own machine, with that connection string:

```bash
cd ~/sentinel
DATABASE_URL="<the neon connection string>" npm run migrate
```

## 3. Create the first operator account

Same connection string:

```bash
DATABASE_URL="<the neon connection string>" npm run analyst -- --create you@example.com --duty operator
```

## 4. Connect the repo to Render

1. Go to render.com, sign up (no card needed for the free tier).
2. **New** -> **Blueprint**, connect your GitHub account, pick this repo.
   Render reads `render.yaml` automatically and proposes the `sentinel`
   web service it describes.
3. Render will ask you to fill in the environment variables marked
   `sync: false` in `render.yaml` - this is where the real values go,
   entered directly in Render's dashboard, never committed to the repo:
   - `DATABASE_URL` - the Neon connection string from step 1
   - `AI_PROVIDER`, `QWEN_API_KEY`, `QWEN_BASE_URL` (or the Anthropic
     equivalents) - same values as your local `.env`
   - `ALLOWED_OPERATORS` - the email(s) allowed to sign in as operator
   - `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`,
     `GITHUB_WEBHOOK_SECRET` - same values as your local `.env`, if you
     want the GitHub integration live on this deployment too
4. Click **Apply**. Render builds the Dockerfile and deploys - the first
   build takes a few minutes.

## 5. Point GitHub's App at the real URL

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
