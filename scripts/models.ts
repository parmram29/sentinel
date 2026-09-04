/**
 * ===========================================================================
 *  npm run models - ask the provider what it will actually serve you
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    "Is DeepSeek enabled on my account?" is a question about somebody's
 *    console, and consoles get redesigned. Describing a menu path is advice
 *    that goes stale and cannot be checked.
 *
 *    The provider already knows the answer. OpenAI-compatible endpoints
 *    expose GET /models, which returns exactly what this key may call - so
 *    this asks, rather than guessing.
 *
 *    It also answers the question one step later, which is the one that
 *    actually costs money: of the models you CAN call, which ones does this
 *    codebase know the price of? An untabulated model is charged at
 *    FALLBACK_RATE, the most expensive in the table, so a budget drains
 *    several times faster than the money does.
 *
 *  IT COSTS NOTHING. Listing models is not an inference call.
 *
 *  USAGE
 *    npm run models              every model the key can reach
 *    npm run models -- --grep deepseek
 *
 *  EDIT THIS FILE WHEN
 *    - a provider exposes its catalogue somewhere other than /models
 */
import {
  FALLBACK_RATE,
  PRICING,
  qwenBaseUrl,
  rateFor,
} from "../src/server/01-config/models.js";

function argStr(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

async function main() {
  // qwenBaseUrl(), NOT process.env.QWEN_BASE_URL.
  //
  //   A BLANK QWEN_BASE_URL IS CORRECT AND MEANS "the default endpoint" -
  //   that is what .env.example tells people to leave it as. Reading the raw
  //   variable saw an empty string and refused to run, telling the user to
  //   set something that was already right.
  //
  //   The config layer exists to resolve exactly this, and going around it
  //   reimplemented the question badly. Anything that needs a setting should
  //   ask 01-config for it rather than read process.env directly.
  const base = qwenBaseUrl().replace(/\/+$/, "");
  const key = process.env.QWEN_API_KEY;

  if (!key) {
    console.log(
      `\n  Set QWEN_API_KEY in .env first. It configures the\n` +
        `  OpenAI-compatible client, which despite the name serves DeepSeek\n` +
        `  and anything else on the same endpoint.\n`,
    );
    process.exit(1);
  }

  console.log(`\n  Asking ${base}/models what this key can call\n`);

  let res: Response;
  try {
    res = await fetch(`${base}/models`, {
      headers: { authorization: `Bearer ${key}` },
    });
  } catch (err: any) {
    console.log(`  Could not reach the endpoint: ${err?.message ?? err}\n`);
    process.exit(1);
  }

  if (!res.ok) {
    const body = await res.text().catch(() => "");
    console.log(`  ${res.status} ${res.statusText}`);
    // The provider's own words. A 401 here means the key, a 403 usually means
    // billing, and guessing between them wastes an afternoon.
    if (body) console.log(`  ${body.slice(0, 300)}\n`);
    process.exit(1);
  }

  const payload = (await res.json()) as { data?: Array<{ id?: string }> };
  const all = (payload.data ?? [])
    .map((m) => m.id)
    .filter((id): id is string => Boolean(id))
    .sort();

  const grep = argStr("--grep");
  const shown = grep ? all.filter((id) => id.includes(grep)) : all;

  if (shown.length === 0) {
    console.log(
      grep
        ? `  Nothing matching "${grep}" among ${all.length} models.\n` +
            `  If you expected it, it is probably not activated on the account yet.\n`
        : `  The endpoint returned no models.\n`,
    );
    return;
  }

  let unpriced = 0;
  for (const id of shown) {
    const known = id in PRICING;
    if (!known) unpriced++;
    const rate = rateFor(id);
    console.log(
      `  ${known ? "  " : "! "}${id.padEnd(34)} $${String(rate.input).padStart(5)} in  $${String(rate.output).padStart(5)} out` +
        (known ? "" : "   NOT PRICED - charged at the fallback rate"),
    );
  }

  console.log(`\n  ${shown.length} model(s)${grep ? ` matching "${grep}"` : ""}.`);

  if (unpriced > 0) {
    console.log(
      `\n  ${unpriced} of them are not in PRICING, so they would be charged at\n` +
        `  $${FALLBACK_RATE.input}/$${FALLBACK_RATE.output} per million tokens - the most expensive rate in the\n` +
        `  table. That is the safe direction to be wrong in, but it means the\n` +
        `  budget is consumed faster than the money is, and audits get refused\n` +
        `  for a ceiling nobody reached.\n\n` +
        `  Add the real rates to PRICING in src/server/01-config/models.ts,\n` +
        `  from the vendor's pricing page.`,
    );
  }
  console.log();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
