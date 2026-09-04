/**
 * ===========================================================================
 *  npm run token - mint, list and revoke service tokens
 * ===========================================================================
 *
 *  USAGE
 *    npm run token -- --list
 *    npm run token -- --mint --label "claude desktop" --scopes audit:run,audit:read
 *    npm run token -- --mint --label "ci" --scopes audit:run --days 90
 *    npm run token -- --revoke 3
 *
 *  WHY MINTING IS A CLI COMMAND AND NOT AN API ENDPOINT
 *    An endpoint that issues credentials is a credential-issuing endpoint,
 *    and it has to be protected by something. Whatever that something is
 *    becomes the real key to the system, so the endpoint has not removed the
 *    problem, only moved it somewhere less visible.
 *
 *    Requiring shell access on the host means the person minting a token
 *    already has the machine. There is nothing left to escalate to.
 *
 *  THE TOKEN IS PRINTED ONCE
 *    Only its digest is stored, so this is genuinely the only time it can be
 *    read. Lose it and mint another - there is no recovery path, by design.
 */
import "dotenv/config";
import {
  listTokens,
  mintToken,
  revokeToken,
  SCOPES,
  type Scope,
} from "../src/server/05-auth/token.js";
import { closeDatabase, hasDatabase, query } from "../src/server/02-data/pool.js";

const argv = process.argv.slice(2);

function flag(name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}
function has(name: string): boolean {
  return argv.includes(`--${name}`);
}

const USAGE = `
  npm run token -- --list
  npm run token -- --mint --label "claude desktop" --scopes audit:run,audit:read
  npm run token -- --mint --label "ci" --scopes audit:run --days 90
  npm run token -- --revoke <id>

  scopes: ${SCOPES.join(", ")}

  Command execution is deliberately not a scope. It stays operator-only,
  behind a human login, and no token can reach it.
`;

/** The operator this token belongs to, from ALLOWED_OPERATORS. */
async function resolveAnalyst(): Promise<number> {
  const email = (process.env.ALLOWED_OPERATORS ?? "").split(",")[0]?.trim();
  if (!email) {
    throw new Error(
      "ALLOWED_OPERATORS is not set in .env, so there is no operator to own this token.",
    );
  }
  const rows = await query<{ analyst_id: string }>(
    `INSERT INTO analyst (email_address, secret_digest)
     VALUES ($1, 'set-a-password-in-phase-2')
     ON CONFLICT ON CONSTRAINT uq_analyst_email
     DO UPDATE SET last_seen_at = now()
     RETURNING analyst_id`,
    [email],
  );
  return Number(rows[0].analyst_id);
}

async function main() {
  if (!hasDatabase()) {
    console.error("\n  DATABASE_URL is not set. Tokens live in the database.\n");
    process.exit(1);
  }

  if (has("mint")) {
    const label = flag("label");
    const scopeArg = flag("scopes");
    if (!label || !scopeArg) {
      console.error(`\n  --mint needs --label and --scopes\n${USAGE}`);
      process.exit(1);
    }

    const scopes = scopeArg.split(",").map((s) => s.trim()) as Scope[];
    const days = Number(flag("days") ?? "0");
    const expiresAt = days > 0 ? new Date(Date.now() + days * 86_400_000) : null;

    const analystId = await resolveAnalyst();
    const minted = await mintToken(analystId, label, scopes, expiresAt);

    console.log(`
  Token minted. THIS IS THE ONLY TIME IT WILL BE SHOWN.

    ${minted.token}

  id      ${minted.tokenId}
  label   ${label}
  scopes  ${scopes.join(", ")}
  expires ${expiresAt ? expiresAt.toISOString() : "never"}

  Put it in your MCP client's env block as SENTINEL_TOKEN.
  Do not commit it, and do not paste it into a chat.
`);
    return;
  }

  if (has("revoke")) {
    const id = Number(flag("revoke"));
    if (!Number.isInteger(id)) {
      console.error(`\n  --revoke needs a numeric id from --list\n${USAGE}`);
      process.exit(1);
    }
    const done = await revokeToken(id);
    console.log(
      done
        ? `\n  Token ${id} revoked. It stops working on the next request.\n`
        : `\n  Token ${id} was already revoked, or does not exist.\n`,
    );
    return;
  }

  if (has("list")) {
    const analystId = await resolveAnalyst();
    const rows = await listTokens(analystId);
    if (rows.length === 0) {
      console.log("\n  No tokens.\n");
      return;
    }
    console.log();
    for (const r of rows) {
      const state = r.revoked_at
        ? "revoked"
        : r.expires_at && r.expires_at < new Date()
          ? "expired"
          : "live";
      console.log(
        `  [${r.service_token_id}] ${r.token_prefix}...  ${state.padEnd(8)} ` +
          `${r.label}  (${r.scopes.join(", ")})  last used ` +
          `${r.last_used_at ? r.last_used_at.toISOString() : "never"}`,
      );
    }
    console.log();
    return;
  }

  console.log(USAGE);
}

main()
  .catch((err) => {
    console.error(`\n  ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  })
  .finally(closeDatabase);
