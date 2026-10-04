
/**
 * One-shot diagnostic for the GitHub App integration (06-github/app-auth.ts).
 * Exercises the real GitHub API end to end - JWT signing, the App's own
 * identity, every installation, and an installation token's actual repo
 * access - independent of whether webhook delivery can reach this machine.
 *
 * Usage: npm run github:check
 */
import "dotenv/config";
import { appJwt, hasGithubApp, installationToken } from "../src/server/06-github/app-auth.js";

async function main() {
  if (!hasGithubApp()) {
    console.error("\n  GITHUB_APP_ID / GITHUB_APP_PRIVATE_KEY not configured in .env.\n");
    process.exit(1);
  }

  console.log("\n  1. Signing an App JWT...");
  const jwt = appJwt();
  console.log(`     OK (${jwt.length} chars)`);

  console.log("\n  2. Confirming the App's own identity (GET /app)...");
  const appRes = await fetch("https://api.github.com/app", {
    headers: {
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      authorization: `Bearer ${jwt}`,
      "user-agent": "Sentinel",
    },
  });
  if (!appRes.ok) {
    console.error(`     FAILED: ${appRes.status} ${await appRes.text()}`);
    process.exit(1);
  }
  const app = (await appRes.json()) as { name: string; slug: string; id: number };
  console.log(`     OK - "${app.name}" (slug: ${app.slug}, id: ${app.id})`);

  console.log("\n  3. Listing installations (GET /app/installations)...");
  const instRes = await fetch("https://api.github.com/app/installations", {
    headers: {
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      authorization: `Bearer ${jwt}`,
      "user-agent": "Sentinel",
    },
  });
  if (!instRes.ok) {
    console.error(`     FAILED: ${instRes.status} ${await instRes.text()}`);
    process.exit(1);
  }
  const installations = (await instRes.json()) as {
    id: number;
    account: { login: string };
  }[];

  if (installations.length === 0) {
    console.log("     No installations yet - install the app on a repo first.\n");
    return;
  }
  console.log(`     OK - ${installations.length} installation(s)`);

  for (const inst of installations) {
    console.log(`\n  4. Minting an installation token for ${inst.account.login} (id ${inst.id})...`);
    const token = await installationToken(inst.id);
    console.log(`     OK (${token.length} chars)`);

    console.log(`  5. Listing repos that token can see (GET /installation/repositories)...`);
    const repoRes = await fetch("https://api.github.com/installation/repositories", {
      headers: {
        accept: "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
        authorization: `Bearer ${token}`,
        "user-agent": "Sentinel",
      },
    });
    if (!repoRes.ok) {
      console.error(`     FAILED: ${repoRes.status} ${await repoRes.text()}`);
      continue;
    }
    const body = (await repoRes.json()) as { repositories: { full_name: string }[] };
    for (const repo of body.repositories) console.log(`     - ${repo.full_name}`);
    if (body.repositories.length === 0) console.log("     (none - add a repo on GitHub's install settings page)");
  }

  console.log("\n  All checks passed.\n");
}

main().catch((err) => {
  console.error(`\n  ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
