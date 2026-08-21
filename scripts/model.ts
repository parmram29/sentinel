/**
 * Cost and profit sandbox: `npm run model -- [flags]`
 *
 * Every number in docs/COST-MODEL.md comes from this script, so the doc and
 * the model cannot drift. Change an assumption on the command line and see the
 * whole P&L move — the point is to interrogate the assumptions, not to trust
 * a table someone else computed.
 *
 *   npm run model                                  # defaults: 30 users
 *   npm run model -- --users 5000 --price 10
 *   npm run model -- --users 5000 --conversion 0.05 --price 20
 *   npm run model -- --audits 20 --chars 100000 --cap 16000
 *   npm run model -- --model qwen-plus --dedup 0
 */
import { estimateCost, actualCost, estimateInputTokens } from "../src/lib/estimate.js";

// Alibaba Model Studio, International (Singapore).
const RATES: Record<string, { input: number; output: number }> = {
  "qwen-flash": { input: 0.05, output: 0.4 },
  "qwen-plus": { input: 0.4, output: 1.2 },
  "claude-opus-4-6": { input: 5, output: 25 },
};

function arg(name: string, fallback: number): number {
  const i = process.argv.indexOf(`--${name}`);
  return i === -1 ? fallback : Number(process.argv[i + 1]);
}
function argStr(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`);
  return i === -1 ? fallback : process.argv[i + 1];
}

const users = arg("users", 30);
const auditsPer = arg("audits", 10); // per user per month
const chars = arg("chars", 50_000);
const cap = arg("cap", 8000); // AUDIT_MAX_TOKENS
const modelName = argStr("model", "qwen-flash");
const dedupRate = arg("dedup", users >= 1000 ? 0.6 : 0); // dedup needs volume to pay off
const typicalOut = arg("out", 3000); // realistic report length
const price = arg("price", 0);
const conversion = arg("conversion", 1); // 1 = everyone pays

const rate = RATES[modelName];
if (!rate) {
  console.error(`Unknown model "${modelName}". Options: ${Object.keys(RATES).join(", ")}`);
  process.exit(1);
}

const usd = (n: number) =>
  n === 0 ? "$0" : n < 0.01 ? `$${n.toFixed(4)}` : n < 100 ? `$${n.toFixed(2)}` : `$${Math.round(n).toLocaleString()}`;

const audits = users * auditsPer;
const worst = estimateCost(chars, cap, rate);
const typical = actualCost(estimateInputTokens(chars), typicalOut, rate);
const effective = typical * (1 - dedupRate);
const inference = effective * audits;

/**
 * Infrastructure is a step function, not a curve. A single small instance
 * carries a demo; past a few hundred users you need shared state, workers, and
 * somewhere to put logs — and that step is most of the bill at every scale.
 */
function infrastructure(u: number): [string, number][] {
  if (u <= 100)
    return [
      ["Hosting (1 small instance)", 7],
      ["Supabase (free tier)", 0],
      ["Domain (amortised)", 1],
    ];
  if (u <= 1000)
    return [
      ["Hosting (2 instances)", 50],
      ["Redis (shared state)", 10],
      ["Supabase Pro", 25],
      ["Logs / metrics", 10],
      ["Domain + bandwidth", 6],
    ];
  return [
    ["App instances (3x)", 75],
    ["Redis (shared state)", 10],
    ["Postgres / Supabase Pro", 25],
    ["Queue workers (2x)", 14],
    ["Log / metrics pipeline", 20],
    ["Bandwidth / egress", 15],
    ["Domain + TLS", 1],
  ];
}

const infra = infrastructure(users);
const fixed = infra.reduce((n, [, c]) => n + c, 0);
const total = fixed + inference;

const line = (s: string) => console.log(s);
const rule = (t = "") => line("=".repeat(68) + (t ? `\n${t}\n` + "=".repeat(68) : ""));

rule();
line(`  ${users.toLocaleString()} users x ${auditsPer} audits/mo = ${audits.toLocaleString()} audits`);
line(`  ${modelName}, ${(chars / 1000).toFixed(0)}k chars/audit, ${cap.toLocaleString()} output cap` +
  (dedupRate ? `, ${(dedupRate * 100).toFixed(0)}% dedup` : ""));
rule();

line("\nPER AUDIT");
line(`  worst case (report hits cap)   ${usd(worst)}`);
line(`  typical (${typicalOut.toLocaleString()}-token report)      ${usd(typical)}`);
if (dedupRate) line(`  effective after dedup          ${usd(effective)}`);

line("\nMONTHLY COST");
for (const [label, cost] of infra) line(`  ${label.padEnd(32)} ${usd(cost).padStart(10)}`);
line(`  ${"Inference".padEnd(32)} ${usd(inference).padStart(10)}`);
line(`  ${"-".repeat(32)} ${"-".repeat(10)}`);
line(`  ${"TOTAL".padEnd(32)} ${usd(total).padStart(10)}`);
line("");
line(`  fixed    ${usd(fixed).padStart(10)}  (${((fixed / total) * 100).toFixed(0)}% of bill)`);
line(`  variable ${usd(inference).padStart(10)}  (${((inference / total) * 100).toFixed(0)}% of bill)`);
line(`  per user ${usd(total / users).padStart(10)}/month`);
line(`  marginal cost of one more user: ${usd(effective * auditsPer)}`);

if (price > 0) {
  const paying = Math.round(users * conversion);
  const revenue = paying * price;
  const profit = revenue - total;
  const marginal = effective * auditsPer;
  rule("PROFIT");
  line(`  ${paying.toLocaleString()} paying users` + (conversion < 1 ? ` (${(conversion * 100).toFixed(0)}% conversion)` : "") + ` @ ${usd(price)}/mo`);
  line(`  revenue   ${usd(revenue).padStart(10)}`);
  line(`  cost      ${usd(total).padStart(10)}`);
  line(`  profit    ${usd(profit).padStart(10)}   ${revenue > 0 ? `${((profit / revenue) * 100).toFixed(1)}% margin` : ""}`);
  line(`  status    ${profit >= 0 ? "PROFITABLE" : "SUBSIDISED"}`);
  if (price > marginal)
    line(`\n  break-even: ${Math.ceil(total / (price - marginal)).toLocaleString()} paying users at this price`);
  else line(`\n  price is below marginal cost (${usd(marginal)}) — never breaks even`);
}

rule("SENSITIVITY — what moves the needle");
const levers: [string, number][] = [
  ["halve output cap", fixed + typical * (1 - dedupRate) * audits * (estimateCost(chars, cap / 2, rate) / estimateCost(chars, cap, rate))],
  ["60% dedup/cache", fixed + typical * 0.4 * audits],
  ["free-tier hosting", Math.max(0, fixed - 7) + inference],
];
for (const [label, alt] of levers) {
  const delta = ((total - alt) / total) * 100;
  line(`  ${label.padEnd(24)} ${usd(alt).padStart(10)}   ${delta >= 0 ? "-" : "+"}${Math.abs(delta).toFixed(0)}%`);
}
line("");
