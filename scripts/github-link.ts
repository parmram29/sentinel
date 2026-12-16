
/**
 * Manually links a GitHub App installation to an analyst, bypassing the
 * browser redirect in 07-routes/github-setup.ts.
 *
 * WHY THIS EXISTS
 *   That route depends on GitHub appending ?installation_id=... when it
 *   redirects back to the Setup URL - and GitHub only does that reliably
 *   on a FRESH install. Reconfiguring permissions or repository access on
 *   an installation that already exists is an UPDATE, and GitHub only
 *   redirects to the Setup URL for an update if "Redirect on update" is
 *   turned on for the App (github.com/settings/apps/<slug>, under Setup
 *   URL) - easy to miss, and the failure mode is exactly "nothing
 *   happens, stuck on GitHub's own settings page" with no error to point
 *   at why. This script does the same database write that route does
 *   (recordInstallation), using an installation id you already have -
 *   it's the number in the URL bar on
 *   github.com/settings/installations/<id>.
 */
import "dotenv/config";
import { closeDatabase, hasDatabase, query } from "../src/server/02-data/pool.js";
import { recordInstallation } from "../src/server/02-data/github-installation.js";

const argv = process.argv.slice(2);
const flag = (n: string) => {
  const i = argv.indexOf(`--${n}`);
  return i >= 0 ? argv[i + 1] : undefined;
};

const USAGE = `
  npm run github:link -- --installation <id> --account <github-login> --email <analyst-email>

  installation  the number in github.com/settings/installations/<id>
  account       the GitHub account or org the app is installed on
  email         the Sentinel analyst to attribute this installation to
`;

async function main() {
  if (!hasDatabase()) {
    console.error("\n  DATABASE_URL is not set. Installations live in the database.\n");
    process.exit(1);
  }

  const installationId = Number(flag("installation"));
  const accountLogin = flag("account");
  const email = flag("email");

  if (!installationId || Number.isNaN(installationId) || !accountLogin || !email) {
    console.error(USAGE);
    process.exit(1);
  }

  const rows = await query<{ analyst_id: string }>(
    "SELECT analyst_id FROM analyst WHERE email_address = $1",
    [email],
  );
  if (rows.length === 0) {
    console.error(`\n  No such analyst: ${email}\n`);
    process.exit(1);
  }

  await recordInstallation(installationId, accountLogin, Number(rows[0].analyst_id));
  console.log(`\n  Linked installation ${installationId} (${accountLogin}) to ${email}.\n`);
}

main()
  .catch((err) => {
    console.error(`\n  ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  })
  .finally(closeDatabase);
