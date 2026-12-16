
import "dotenv/config";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import { closeDatabase, hasDatabase, query } from "../src/server/02-data/pool.js";
import { hashPassword, passwordProblems } from "../src/server/05-auth/password.js";
import { revokeAllSessions } from "../src/server/05-auth/session.js";

const argv = process.argv.slice(2);
const flag = (n: string) => {
  const i = argv.indexOf(`--${n}`);
  return i >= 0 ? argv[i + 1] : undefined;
};
const has = (n: string) => argv.includes(`--${n}`);

const USAGE = `
  npm run analyst -- --list
  npm run analyst -- --create you@example.com [--duty operator|reviewer]
  npm run analyst -- --password you@example.com
  npm run analyst -- --revoke-sessions you@example.com
  npm run analyst -- --delete you@example.com
`;



let pipedLines: string[] | null = null;

async function readPipedLines(): Promise<string[]> {
  if (pipedLines) return pipedLines;
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  pipedLines = Buffer.concat(chunks).toString("utf8").split("\n");
  return pipedLines;
}

let pipeCursor = 0;

function askSecret(prompt: string): Promise<string> {
  
  
  
  
  
  
  if (!process.stdin.isTTY) {
    return readPipedLines().then((lines) => lines[pipeCursor++] ?? "");
  }

  let muted = false;
  const mutedOut = new Writable({
    write(chunk, encoding, callback) {
      if (!muted) process.stdout.write(chunk, encoding);
      callback();
    },
  });

  const rl = createInterface({
    input: process.stdin,
    output: mutedOut,
    terminal: true,
  });

  return new Promise((resolve) => {
    rl.question(prompt, (answer) => {
      rl.close();
      process.stdout.write("\n");
      resolve(answer);
    });
    muted = true;
  });
}

async function readNewPassword(): Promise<string> {
  const first = await askSecret("  New password (not shown): ");
  const problems = passwordProblems(first);
  if (problems.length > 0) {
    console.error(`\n  ${problems[0]}\n`);
    process.exit(1);
  }
  const again = await askSecret("  Repeat it: ");
  if (first !== again) {
    console.error("\n  They do not match. Nothing was changed.\n");
    process.exit(1);
  }
  return first;
}

async function main() {
  if (!hasDatabase()) {
    console.error("\n  DATABASE_URL is not set. Accounts live in the database.\n");
    process.exit(1);
  }

  if (has("create")) {
    const email = flag("create");
    const duty = flag("duty") ?? "reviewer";
    if (!email) {
      console.error(USAGE);
      process.exit(1);
    }
    if (duty !== "operator" && duty !== "reviewer") {
      console.error(`\n  --duty must be "operator" or "reviewer".\n`);
      process.exit(1);
    }

    const password = await readNewPassword();
    const digest = await hashPassword(password);

    const rows = await query<{ analyst_id: string }>(
      `INSERT INTO analyst (email_address, secret_digest, duty)
       VALUES ($1, $2, $3)
       ON CONFLICT ON CONSTRAINT uq_analyst_email DO NOTHING
       RETURNING analyst_id`,
      [email, digest, duty],
    );

    if (rows.length === 0) {
      
      
      console.error(
        `\n  ${email} already exists. Use --password to change its password.\n`,
      );
      process.exit(1);
    }

    console.log(`\n  Created ${email} as ${duty}.\n`);
    return;
  }

  if (has("password")) {
    const email = flag("password");
    if (!email) {
      console.error(USAGE);
      process.exit(1);
    }

    const password = await readNewPassword();
    const digest = await hashPassword(password);

    const rows = await query<{ analyst_id: string }>(
      `UPDATE analyst SET secret_digest = $2
        WHERE email_address = $1
      RETURNING analyst_id`,
      [email, digest],
    );
    if (rows.length === 0) {
      console.error(`\n  No such analyst: ${email}\n`);
      process.exit(1);
    }

    
    
    
    const killed = await revokeAllSessions(Number(rows[0].analyst_id));
    console.log(
      `\n  Password changed for ${email}. ${killed} session${killed === 1 ? "" : "s"} revoked.\n`,
    );
    return;
  }

  if (has("revoke-sessions")) {
    const email = flag("revoke-sessions");
    const rows = await query<{ analyst_id: string }>(
      "SELECT analyst_id FROM analyst WHERE email_address = $1",
      [email],
    );
    if (rows.length === 0) {
      console.error(`\n  No such analyst: ${email}\n`);
      process.exit(1);
    }
    const n = await revokeAllSessions(Number(rows[0].analyst_id));
    console.log(`\n  Revoked ${n} session${n === 1 ? "" : "s"} for ${email}.\n`);
    return;
  }

  if (has("delete")) {
    const email = flag("delete");
    if (!email) {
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
    const analystId = Number(rows[0].analyst_id);


    await revokeAllSessions(analystId);

    try {
      await query("DELETE FROM analyst WHERE analyst_id = $1", [analystId]);
    } catch (err) {


      console.error(
        `\n  Could not delete ${email}: this account has audit history ` +
          `(inspections, engagements, or events) that a foreign key refuses ` +
          `to let the DELETE silently take with it. Their sessions are ` +
          `already revoked, so they are locked out either way - this is only ` +
          `about whether the row itself can go.\n\n  ${
            err instanceof Error ? err.message : String(err)
          }\n`,
      );
      process.exit(1);
    }

    console.log(`\n  Deleted ${email}. Sessions revoked, account removed.\n`);
    return;
  }

  if (has("list")) {
    const rows = await query<{
      email_address: string;
      duty: string;
      enrolled_at: Date;
      last_seen_at: Date | null;
      live_sessions: string;
    }>(
      `SELECT a.email_address
            , a.duty
            , a.enrolled_at
            , a.last_seen_at
            , count(g.access_grant_id) FILTER (
                WHERE g.revoked_at IS NULL AND g.expires_at > now()
              )::text AS live_sessions
         FROM analyst AS a
         LEFT JOIN access_grant AS g ON g.analyst_id = a.analyst_id
        GROUP BY a.analyst_id
        ORDER BY a.enrolled_at`,
    );

    if (rows.length === 0) {
      console.log("\n  No accounts yet. Create one with --create.\n");
      return;
    }
    console.log();
    for (const r of rows) {
      console.log(
        `  ${r.email_address.padEnd(34)} ${r.duty.padEnd(9)} ` +
          `sessions=${r.live_sessions.padEnd(3)} last seen ` +
          `${r.last_seen_at ? r.last_seen_at.toISOString().slice(0, 16) : "never"}`,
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
