/**
 * ===========================================================================
 *  npm run reach - can this machine actually talk to the other one?
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    Connecting a second machine fails in four places, and from the client
 *    they all look identical: a request that does not come back.
 *
 *      1. nothing is listening        the server is not running
 *      2. bound to loopback only      running, and only to itself (HOST)
 *      3. a firewall                  reachable by the host, not by you
 *      4. the token                   reachable, authenticated, refused
 *
 *    Each has a different fix and guessing between them wastes an evening.
 *    This walks them in order and stops at the first that fails, so the
 *    output names one thing to do rather than a list of possibilities.
 *
 *  USAGE
 *    npm run reach                          uses SENTINEL_API_URL from .env
 *    npm run reach -- --url http://kali.local:3000
 *
 *  EDIT THIS FILE WHEN
 *    - a new failure mode turns out to be common enough to name
 */
import "dotenv/config";
import net from "node:net";
import { envStr } from "../src/server/01-config/env.js";

const ok = (m: string) => console.log(`  \x1b[32m[ok]\x1b[0m ${m}`);
const bad = (m: string) => console.log(`  \x1b[31m[!!]\x1b[0m ${m}`);
const note = (m: string) => console.log(`      ${m}`);

function argStr(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

/** A TCP connect, which distinguishes "nothing listening" from "no answer". */
function canConnect(host: string, port: number, ms = 4000): Promise<string | null> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    const done = (result: string | null) => {
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(ms);
    socket.once("connect", () => done(null));
    // ECONNREFUSED means something answered "no" - the host is up and nothing
    // is on that port. A TIMEOUT usually means a firewall dropped it silently,
    // which is a different fix, so the two are reported differently.
    socket.once("timeout", () => done("timeout"));
    socket.once("error", (err: NodeJS.ErrnoException) => done(err.code ?? "error"));
    socket.connect(port, host);
  });
}

async function main() {
  const raw = argStr("--url") ?? envStr("SENTINEL_API_URL", "http://127.0.0.1:3000");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    console.log(`\n  "${raw}" is not a URL. Set SENTINEL_API_URL in .env.\n`);
    process.exit(1);
  }

  const port = Number(url.port || (url.protocol === "https:" ? 443 : 80));
  console.log(`\n  Checking ${url.origin}\n`);

  // --- 1 and 2: is anything listening, and is it listening to US ----------
  const connectError = await canConnect(url.hostname, port);
  if (connectError) {
    bad(`cannot open a TCP connection to ${url.hostname}:${port} (${connectError})`);
    console.log();
    if (connectError === "ECONNREFUSED") {
      note("Something answered, and nothing is on that port. Either the server");
      note("is not running, or it is bound to loopback only. On the server:");
      note("");
      note("  npm start          and read the 'Bound to' line in the banner");
      note("");
      note("HOST=127.0.0.1 means it will only ever answer itself. For another");
      note("machine to reach it, either unset HOST or use an SSH tunnel -");
      note("the tunnel is the better answer on a network you do not control.");
    } else if (connectError === "timeout") {
      note("No answer at all, which is usually a firewall dropping the packet");
      note("rather than refusing it. On Kali:");
      note("");
      note(`  sudo ufw allow from 192.168.0.0/16 to any port ${port}`);
      note("");
      note("Opening a port to a network is a decision. An SSH tunnel needs no");
      note("firewall change at all, because the traffic rides the SSH port you");
      note("already allow.");
    } else if (connectError === "ENOTFOUND" || connectError === "EAI_AGAIN") {
      note(`"${url.hostname}" does not resolve from this machine.`);
      note("");
      note(".local names need mDNS, which is normal on macOS and needs");
      note("avahi-daemon on Kali. The address always works:");
      note("");
      note("  ip -4 addr        on the Kali box, or read the banner");
    }
    console.log();
    process.exit(1);
  }
  ok(`TCP connect to ${url.hostname}:${port} succeeded`);

  if (url.protocol === "http:" && !["localhost", "127.0.0.1", "::1"].includes(url.hostname))
    console.log(
      `  \x1b[33m*\x1b[0m plain HTTP to another machine: the token and every audited\n` +
        `      file cross the network readable. Fine on a lab you control, and\n` +
        `      an SSH tunnel costs nothing. See docs/TWO-MACHINES.md.`,
    );

  // --- 3: is it Sentinel, and is it healthy -------------------------------
  try {
    const res = await fetch(`${url.origin}/health`);
    const body: any = await res.json().catch(() => ({}));
    if (body?.status) {
      ok(`/health says ${body.status}${body.database ? `, database ${body.database}` : ""}`);
      if (body.database === "down")
        note("The app is up and the database is not, so login will fail.");
    } else {
      bad(`something is listening on ${port} but it does not look like Sentinel`);
      note("Another service may already own that port. Try PORT=3001.");
      process.exit(1);
    }
  } catch (err: any) {
    bad(`/health did not answer: ${err?.message ?? err}`);
    process.exit(1);
  }

  // --- 4: the token -------------------------------------------------------
  const token = process.env.SENTINEL_TOKEN?.trim();
  if (!token) {
    console.log(
      `\n  No SENTINEL_TOKEN set, so the API was not tested.\n\n` +
        `  Mint one ON THE SERVER, not here:\n\n` +
        `    npm run token -- --mint --label "mac" --scopes audit:run,audit:read\n`,
    );
    return;
  }

  const res = await fetch(`${url.origin}/api/history`, {
    headers: { authorization: `Bearer ${token}` },
  });

  if (res.status === 401 || res.status === 403) {
    bad(`the token was refused (HTTP ${res.status})`);
    note("Revoked, expired, or minted on a different machine's database.");
    note("Tokens live in the server's Postgres, so one minted on the Mac is");
    note("meaningless to a Sentinel running on Kali.");
    process.exit(1);
  }

  if (!res.ok) {
    bad(`/api/history returned HTTP ${res.status}`);
    process.exit(1);
  }

  ok("the token authenticated against /api/history");
  console.log(`\n  Reachable and authenticated. The MCP server will work with this.\n`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
