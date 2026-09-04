# Cost model, complexity, and scaling

Reference for how Sentinel spends money, why it is structured this way, and what
has to change to run it for thousands of users. Source material for the cost
section of the project report.

All figures use Alibaba Model Studio International (Singapore) rates:

| Model | Input $/M tokens | Output $/M tokens |
| --- | --- | --- |
| `qwen-flash` | $0.05 | $0.40 |
| `qwen-plus` | $0.40 | $1.20 |
| `claude-opus-4-6` *(not in default ladder)* | $5.00 | $25.00 |

---

## 1. What actually drives the bill

An audit is **one API call**. Its price is:

```
cost = (input_tokens / 1M) x input_rate  +  (output_tokens / 1M) x output_rate
```

Input tokens scale with the file. Output tokens **do not** - every audit writes a
full findings report, so output lands near the cap no matter how small the input.

That single fact drives every decision below. Output is a near-fixed cost per
call, so:

> **Total cost is governed by the number of calls, not the size of the files.**

A 5 KB file and a 50 KB file cost far more similarly than intuition suggests,
because both pay the same output bill.

---

## 2. Big-O: worst and best case

### The plain-English version

Big-O is a way of saying *"if the input gets bigger, how much more work is
there?"* - ignoring details like how fast the computer is.

Think of reading a stack of exam papers:

- **O(1) - constant.** You only look at the top paper. Whether the stack is 10
  or 10,000 papers, you do the same work. Instant either way.
- **O(log n) - logarithmic.** Like guessing a number between 1 and 1000 by
  halving: 500, 250, 125... You reach the answer in ~10 guesses, and *doubling*
  the range only adds **one** more guess. Growth is brutally slow, in a good way.
- **O(n) - linear.** You read every paper. Twice the stack, twice the time.
- **O(n^2) - quadratic.** You compare every paper to every other paper. Ten
  papers is 100 comparisons; 100 papers is 10,000. This is where things die.

**Worst case** is the unluckiest input - the answer is the last paper in the
stack. **Best case** is the luckiest - it is the first one you pick up.
Engineering is planned against the worst case, because that is the one that
takes the site down. Best case is what you get on a good day and cannot rely on.

### Applied to Sentinel

| Operation | Best case | Worst case | Why |
| --- | --- | --- | --- |
| `selectModel(chars)` - pick a tier | **O(1)** | **O(1)** | One `log10` and a clamp. Payload size does not matter; it never reads the file |
| `governBudget()` - afford a tier | **O(1)** - first tier fits | **O(k)** - k = ladder size (2) | Steps down the ladder at most k times. k is a constant, so effectively O(1) |
| `estimateCost()` | **O(1)** | **O(1)** | Arithmetic on `chars`, not a scan |
| Single audit request | **O(n)** - n = payload characters | **O(n)** | The model must read every token. Irreducible: you cannot audit code you do not read |
| `runBatchAudit()` - m files | **O(1)** - budget exhausted, refuses immediately | **O(m | n)** | m sequential calls, each O(n) in its own file |
| Threat signature scan | O(n) | **O(2^n)** *in theory* | Regex backtracking. Mitigated: patterns are bounded (`{0,80}`) and payload is capped |
| `isCommandAllowed()` | O(1) | **O(a | L)** - a = allowlist size | Trivial at a = 20 |

**The one that matters is the audit itself: O(n), and unavoidable.** You cannot
review a file without reading it. Since cost is linear in n and n is bounded by
`PUBLIC_MAX_PAYLOAD` / `MAX_PAYLOAD`, **the payload cap is the hard ceiling on
per-call cost.** Everything else is bookkeeping.

The batch is **O(m | n)** - worst case, every file audited. Best case is O(1)
when the governor refuses up front. That gap is exactly what the budget
machinery exists to control.

---

## 3. The budget governor

The ladder answers *"which model suits this payload?"* It cannot answer *"can I
still afford that model in week three?"* The governor answers the second.

```
governBudget(chars, maxTokens):
    remaining = monthly_budget - spent_this_month
    tier      = selectModel(chars)          # ladder's preference

    for i from tier down to 0:              # step DOWN, never up
        worst_case = estimateCost(chars, maxTokens, rate[i])
        if worst_case <= remaining:
            return model[i]                 # affordable - take it

    return REFUSE                           # even the cheapest will not fit
```

Three properties worth naming:

1. **Worst-case admission.** A call is admitted only if its *maximum possible*
   cost fits the remaining budget. The cap therefore cannot be overshot, even
   when a report runs long.
2. **Graceful degradation.** When money runs short the service gets *cheaper*,
   not *unavailable*. A `qwen-flash` report beats no report.
3. **Refusal is the last resort**, not the first.

### Honest measurement

Simulated over a full $10 month of 50 KB files:

| | Audits |
| --- | --- |
| No governor (always `qwen-plus`, hard stop) | 401 |
| With governor | 402 |

**The governor buys +1 audit - a 0% throughput gain.** With only two
closely-priced Qwen tiers, the downgrade only triggers in the final fractions of
a dollar. Its value here is *graceful degradation*, not capacity.

The governor becomes materially valuable when the price spread across tiers is
wide - restore `claude-opus-4-6` to the ladder and it prevents a single
expensive call from consuming a fifth of the month. **It is insurance, not an
optimisation.** Claiming otherwise would be overselling it.

---

## 4. Where the savings actually are

One 50 KB audit, and what $10 buys:

| Configuration | Per audit | Audits per $10 | Saving |
| --- | --- | --- | --- |
| `qwen-plus`, 16k cap *(current)* | $0.0249 | 401 | baseline |
| Halve `AUDIT_MAX_TOKENS` to 8k | $0.0153 | 652 | **39%** |
| Force `qwen-flash` | $0.0071 | 1,405 | **71%** |
| `qwen-flash` + 8k cap | $0.0039 | 2,554 | **84%** |

**`AUDIT_MAX_TOKENS` is the strongest single lever**, because output tokens are
the near-fixed floor on every call. Halving it costs nothing when reports come
in short - it only truncates reports that would have run long, and truncation is
now detected and reported rather than silently corrupting the JSON.

### $10/month capacity, current settings

| Workload | Worst case | Typical (~3k-token report) |
| --- | --- | --- |
| Small files (5 KB) | ~1,545/mo | ~7,865/mo |
| Medium files (50 KB) | ~401/mo | ~1,073/mo |
| Whole-repo runs (40 files) | ~26/mo | ~83/mo |

Raw capacity on `qwen-flash`: **$10 = 200M input tokens or 25M output tokens.**

---

## 5. Scaling to 5,000 users

Assume 4 audits per user per month at 50 KB - **20,000 audits/month**.

| Configuration | Monthly cost |
| --- | --- |
| `qwen-plus`, 16k cap (today's defaults) | **$498** |
| `qwen-flash`, 8k cap | **$78** |
| Plus 60% dedup/cache hit rate | **$31** |

That is **$0.0063 per user per month** at the cheapest configuration - the
difference between a hobby project and a viable service is configuration, not
architecture.

### The three changes that produce that

1. **Content-hash deduplication.** Hash each payload; if it has been audited
   before, return the stored report. Codebases are highly repetitive across
   users (same `package.json`, same boilerplate, same vendored files), so a
   60%+ hit rate is realistic. This is the single largest saving at volume, and
   it is a cache lookup, not model work.
2. **Prompt caching.** The system prompt is ~4k tokens resent on every call.
   Providers charge roughly 90% less for a cached prefix. Free money above a few
   hundred calls a day.
3. **Lower `AUDIT_MAX_TOKENS`.** 39% off, one environment variable.

### What breaks first - marked `SCALE (5k users)` in the code

Every item below is annotated at its exact location in the source.

| Location | Problem at scale | Fix |
| --- | --- | --- |
| `server.ts` - `monthlySpend` | Per-process, resets on deploy; multi-instance double-spends | Redis `INCRBYFLOAT` on `spend:YYYY-MM`, keyed per tenant |
| `server.ts` - `blockedIPs`, `strikeMap` | Per-instance; an IP blocked on one node is free on the next | Redis with TTL |
| `server.ts` - `rateLimitStore` | Effective limit multiplies by instance count (10/min x 4 nodes = 40/min) | Shared counter or edge rate limiter |
| `server.ts` - `eventLog` | Ring buffer lost on restart; not an audit trail | Ship to Loki / CloudWatch / Datadog |
| `server.ts` - `runAudit()` | Cold call every time; full prompt resent; no dedup | Prompt caching + content-hash store |
| `src/App.tsx` - `runBatchAudit()` | Browser-driven sequential loop; tab must stay open | Server-side job queue (BullMQ/SQS) + worker pool, progress over SSE |

**Order of work if this ever needs to scale:** shared state (correctness) ->
dedup + prompt caching (cost) -> job queue (UX). Doing them in the other order
gives you a fast system that bills twice.

---

## 6. Summary

- Cost is driven by **call count**, not file size, because output tokens are a
  near-fixed floor per call.
- The audit itself is **O(n) and irreducible**; the payload cap is therefore the
  real ceiling on per-call cost.
- The **ladder** picks the cheapest suitable model; the **governor** guarantees
  the monthly cap and degrades gracefully instead of failing at a cliff.
- The governor is **insurance, not throughput** - measured at +1 audit per month
  on the current two-tier ladder.
- Real savings come from **`AUDIT_MAX_TOKENS` (39%)**, **tier choice (71%)**,
  and at volume **deduplication and prompt caching**.
- At 5,000 users, tuned configuration takes the bill from **$498/mo to about
  $31/mo** - roughly **$0.006 per user**.

---

## 7. Unit economics at 30 users (the real near-term target)

5,000 users is the expansion case. The demo tops out around **30 users**, and at
that size the shape of the bill is completely different - worth stating plainly
because it changes what is worth optimising.

Assumes the tuned configuration (`qwen-flash`, 8k output cap, 50 KB files).

### Inference alone

| Usage | Worst case | Typical (~3k-token report) |
| --- | --- | --- |
| 4 audits/user/mo (120 total) | $0.47/mo | $0.23/mo |
| 10 audits/user/mo (300 total) | $1.17/mo | $0.57/mo |
| 20 audits/user/mo (600 total) | $2.35/mo | $1.15/mo |

### The full bill

At 10 audits/user/month:

| Line item | Cost | Nature |
| --- | --- | --- |
| Qwen inference (300 audits) | $1.17 | scales with use |
| Hosting (small Render/Railway instance) | $7.00 | **fixed - paid at zero users** |
| Supabase | $0.00 | free tier covers ~50k MAU |
| Domain (amortised) | $1.00 | fixed |
| **Total** | **$9.17** | |

> **The LLM is 12.8% of the bill. Hosting is 76%.**

**Cost per user: $0.31/month.**

This inverts the optimisation priority at this scale. Token tuning saves cents;
the fixed hosting line is the whole cost. Free-tier hosting (Fly.io's allowance,
an always-free VPS tier, or a Cloudflare tunnel from a machine already running)
takes the total to roughly **$1-2/month** - an ~80% cut that no amount of
prompt engineering could match.

The $10 Qwen budget is not the binding constraint at this size: exhausting it
would take about **85 audits per user per month**.

### Break-even

| Price | Revenue (30 users) | Margin |
| --- | --- | --- |
| $0 (free) | $0 | -$9.17 - subsidised |
| $1/user/mo | $30 | **+$21** |
| $3/user/mo | $90 | **+$81** |
| $5/user/mo | $150 | **+$141** |

**Break-even is $0.31/user/month.** Any nominal price clears costs, because
fixed hosting dominates and marginal cost per audit is a fifth of a cent. The
economics are not the hard part of this business; distribution is.

---

## 8. What RAG does to the model

Retrieval-augmented generation is usually described as a quality feature. Its
cost behaviour is the opposite of what people expect.

### RAG makes each call *more* expensive, not less

RAG works by **injecting retrieved context into the prompt**. Those are input
tokens, billed like any others. A RAG call is strictly more expensive than the
same call without it.

Adding ~2,000 tokens of retrieved context per audit:

| Model | Added per audit | At 300 audits/mo |
| --- | --- | --- |
| `qwen-flash` | $0.0001 | **$0.03/mo** |
| `qwen-plus` | $0.0008 | **$0.24/mo** |

On Qwen this is rounding error. On Opus the same 2,000 tokens would cost $0.01
per call - 100x more, and a genuine reason to keep RAG off an expensive model.

RAG pays for itself in cost terms only when the retrieved context lets you use a
*smaller model* or produce a *shorter output* than you otherwise could. Adopt it
for answer quality; do not expect it to reduce the bill.

### One-time corpus embedding

30 users x ~500 KB of code ~ 4.3M tokens:

| Assumed rate | One-time cost |
| --- | --- |
| $0.02/M tokens | ~$0.09 |
| $0.07/M tokens | ~$0.30 |

> **Rate unverified.** Alibaba publishes billing *documentation* for text
> embedding but not a public per-token price. Range above is industry-typical
> and should be confirmed against an actual invoice before being quoted.

### The decision that actually matters

| Choice | Cost | Verdict |
| --- | --- | --- |
| `pgvector` inside existing Supabase | **$0** | correct at this scale |
| Dedicated vector DB (Pinecone et al.) | **$70+/mo** | would **8x** the total bill |

A managed vector database costs more than everything else in the system
combined. At 30 users - and well past it - `pgvector` in the Postgres already
being paid for is the right answer.

### RAG vs fine-tuning

Fine-tuning ("build upon my model") means paying for a training run *and*
hosting a custom endpoint, which is a recurring fixed cost regardless of use.
That structure is wrong for 30 users: it converts a $1/month variable cost into
a much larger fixed one.

RAG keeps costs variable and the knowledge base editable without retraining.
Revisit fine-tuning only when request volume is high enough that a dedicated
endpoint is cheaper per call than per-token billing - far beyond this scale.
