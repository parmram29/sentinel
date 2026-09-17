# Phase 11: corroboration, and what Shannon says about it

Status: **Step 1 built (the mechanism), not yet wired into the ranking.**
Written after reading Keygraph's Shannon, an open-source autonomous pentester
solving the same problem from the opposite direction. The argument came before
the code, because the maths has a trap in it. `src/lib/corroborate.ts` now
finds the agreements and `exposureOf` (L.5) carries the bounded multiplier; the
default ranking still calls plain `byRisk`, and stays that way until Step 2
measures a lift. See `RESUME(corroboration-measured)` and section 6 below.

---

## 1. The problem both projects exist to solve

Point a language model at source code and it produces confident text that is
wrong a lot. Sentinel measured its own model at **51.5% precision**: when it
speaks, it is right about half the time.

So any serious tool in this space has to answer one question: **why should
anybody believe a finding?**

There are exactly two families of answer, and Shannon and Sentinel took one
each.

| | Shannon | Sentinel |
|---|---|---|
| The answer | **Prove it.** Exploit the vulnerability for real. | **Measure it.** Report how often this detector is right. |
| Output shape | Binary: `status: exploited`, or discarded | Graduated: a probability, an impact, a rank |
| Precision | Effectively 100% for what survives | 51.5%, stated, with an interval |
| Recall | Only what an agent could exploit | 94.3% of what is there |
| Needs | A running app, a sandbox, 1 to 1.5 hours, LLM spend | Static text, seconds, a fifth of a cent |
| Side effects | Mutates application state | None |

Neither is wrong. They are different points on the same trade-off, and being
able to say that in one sentence is worth more than either tool.

## 2. Where both projects independently landed on the same rule

Shannon's CI documentation says:

> "A code-analysis hypothesis does not fail the pipeline. Severity gates
> count only findings with `status: exploited`."

Sentinel's `blocksMerge()` has enforced the same thing since phase 7: **a
model finding can never fail a build.**

Two projects, no contact, same conclusion: *an unverified opinion from a
language model may inform a human, and may not block one.* That is worth
citing in the write-up, because a rule two independent designs arrive at is
stronger evidence than a rule one design asserts.

## 3. What Shannon does that Sentinel should not copy

Their stage 4 runs exploitation agents against the live application. It is
the right call for them and the wrong call here, for reasons that are not
about ambition:

- **Legal.** `docs/SCANNING.md` already opens with the Computer Misuse Act
  because sending packets at another machine is a legal act. *Exploiting* one
  is a considerably larger one, and the boundary between "authorised test"
  and "offence" is consent, which a university project cannot reliably obtain.
- **Their own warning.** Shannon states it should not be pointed at untrusted
  codebases, because of prompt-injection risk, and that it mutates
  application state. Both are honest, and both are disqualifying for a tool
  meant to audit code somebody hands you.
- **Hardware.** A 4 GB laptop cannot host a sandboxed target application, the
  tool, and a database.
- **Time.** 1 to 1.5 hours per run against Sentinel's seconds. That is not a
  slower version of the same product; it is a different product with a
  different place in a working day.

**But the principle underneath it transfers completely**, and that principle
is Phase 11:

> A finding that survived an independent check is worth more than one that
> did not.

Exploitation is the strongest possible version of that check: reality itself
agrees. Corroboration between detectors is a much weaker version, and it is
free. The interesting question is *how much weaker*, and that is a maths
question rather than an engineering one.

## 4. Matching has to come first, and it is the undocumented part

Shannon's stage 3 "merges both streams of candidates, deduplicates the
overlap, and groups what remains into an exploitation queue." **How it
decides two candidates are the same issue is not documented publicly.** That
is the hard part, and their README does not answer it.

Sentinel is unusually well placed here, because phase 5a already built
finding identity that survives re-auditing. Phase 11 should reuse it rather
than invent a second notion of sameness.

Two findings corroborate only when they are claims about **the same
underlying fact**. Realistically, for Sentinel's four detectors:

| Pair | Example |
|---|---|
| model + secret | Model says "hardcoded credential, line 12"; the secret detector matches a published key prefix on line 12 |
| model + dependency | Model says "this library looks outdated"; OSV has a CVE for that exact version |
| model + host | Model says "debug mode is enabled in this config"; the host audit sees the dev server listening externally |
| host + scanner | The host audit reads `PermitRootLogin yes`; nmap from another machine confirms 22 is open |

A finding pair that fails the matching test is not corroboration. It is two
unrelated findings, and treating them as mutual support would inflate both
for no reason.

## 5. The trap: multiplying probabilities assumes independence

This is the part to get right, and the obvious approach is wrong.

If detector A says a finding is real with probability `pA`, and detector B
says the same with `pB`, the tempting combination is noisy-OR:

```
P(real | A and B)  =  1 - (1 - pA)(1 - pB)
```

With `pA = 0.5` and `pB = 0.4` that gives **0.70**, a large jump from either.

**It is only valid if A and B fail independently, and they mostly do not.**
Two detectors reading the same source file share:

- the same input, so a file that is misleading misleads both;
- often the same surface signal, such as a string that looks like a key;
- correlated failure modes, such as both being fooled by a test fixture.

Multiplying correlated evidence is the classic naive-Bayes overconfidence
failure. It would produce exactly the thing this project exists to avoid: a
number that looks rigorous and is not earned.

### The degrees of independence actually available

Not all pairs are equally correlated, and the difference is principled:

| Tier | Relationship | Example | Strength |
|---|---|---|---|
| **Same input** | Both read the same file | model + secret | Weak. They can be wrong together. |
| **Different input** | One reads source, one probes the network | host + scanner | Strong. Inside and outside are separate observations. |
| **Reality** | An exploit succeeded | Shannon's stage 4 | Conclusive, and out of scope here. |

The `host + scanner` pair is the genuinely interesting one, because it is the
only pair in Sentinel with real independence: one reads a config file on the
machine, the other completes a TCP handshake from off it. Those two can only
agree by accident if the fact is true.

That tiering is the actual intellectual content of Phase 11, and it is
defensible in a way "we multiplied the probabilities" is not.

## 6. What to build, and in which order

### Step one: corroboration as a capped exposure multiplier - BUILT

Implemented in `src/lib/corroborate.ts` (matching and tiering) and
`exposureOf()` in `src/lib/risk.ts` (the multiplier), with `byRiskCorroborated`
as the opt-in ranker. Matching is conservative on purpose - a shared port, a
shared name@version, or overlapping SPECIFIC source lines, and never two
findings from the same detector. The tier is "spans the on-machine/off-machine
boundary": host + scanner is different-input, everything else same-input.

Do **not** modify `P(real | detector)` at first. Instead treat agreement the
way `exposureOf()` already treats the KEV catalogue: a bounded multiplier on
impact, with the bound stated and defended.

```
same-input agreement       x 1.25
different-input agreement  x 1.5
```

Both sit inside the rule `exposureOf` is already documented by - every factor
stays within a factor of two of 1.0 - and both sit below the KEV multiplier
of 2, which is correct, because "a government agency observed this being
exploited" is stronger evidence than "two of my own detectors agree".

Why this rather than a probability update:

- it reuses a mechanism already in the codebase, tested and documented;
- it cannot push a finding past `MAX_PROBABILITY`, because it never touches
  probability;
- it is honest about being a judgement rather than an inference, which the
  existing 0.6 `probable` discount already sets the precedent for;
- it degrades to "no effect" when nothing matches, which is the common case.

### Step two: measure whether it helps, before believing it - INSTRUMENT BUILT

The corpus can answer this. For each corroborated pair in the 100 labelled
cases, is the corroborated finding more often real than an uncorroborated one
from the same detector?

If corroborated findings are not measurably more reliable, **the multiplier
should be 1.0 and the feature should not ship**. Writing that down now is what
stops this becoming a feature that exists because it sounded clever.

The measure is now `src/eval/corroboration-lift.ts` (EVAL 5), printed by
`npm run evaluate`. It buckets every reported finding by corroboration tier and
prints P(real | bucket) with a Wilson lower bound, and it states the ship rule
in code: a tier's multiplier is earned only when its corroborated rate's lower
bound clears the uncorroborated point rate, and too few corroborated findings is
"not yet", never "ship it". A deterministic-only run shows ~0 corroborated
findings (the detectors seldom name the same coordinate), so the decision comes
from a run **with the model** - `npm run evaluate -- --model` - whose line-level
findings overlap the deterministic ones. Until that run reports a justified
tier, `byRisk` stays the default. The instrument is built; the verdict waits on
the model run, which is now a one-command job rather than a build.

### Step two, MEASURED: 0 corroborated findings, so it does not ship

Ran `npm run evaluate -- --model` on the 100-case corpus (qwen-flash). Result:

```
uncorroborated   48/89 real  53.9%  (LB 43.6%)
same-input       0/0 real
different-input  0/0 real
No tier is justified yet: the multiplier stays 1.0 and byRisk stays the default.
```

Zero corroborated findings, and the reason is structural, not a shortfall to
tune away:

- This corpus is single source files, so it runs only the **secret** and
  **model** detectors. There is no host audit and no network scan on a source
  file, so the **different-input** tier (host + scanner agreeing on a port) has
  nothing to fire on at all.
- The **same-input** tier would need the model and the secret scanner to survive
  as two findings on the same coordinate. But `audit.ts` deliberately DEDUPES
  them: a model finding that lands on a credential the scanner already found is
  superseded, not kept ("the deterministic version supersedes it"). The overlap
  corroboration keys on is removed one line before corroboration could see it.

So the source corpus cannot measure corroboration by construction, and the ship
rule correctly refuses the multiplier. **The feature does not ship. The
multiplier stays 1.0, `byRisk` stays the default.** That is the honest close of
Phase 11 on the evidence available.

`RESUME(corroboration-corpus)` reserves the only thing that could change this: a
purpose-built corpus of MULTI-DETECTOR targets - a host with open ports that a
scan also sees, a dependency present in both a lockfile and the installed set,
labelled real/not-real - where corroboration can actually occur. Until that
corpus exists and shows a lift, the mechanism stays built, tested, and unused,
which is the correct state for an unproven idea.

### Step three: the probability update, only if the data supports it

Once there is a measured lift, the multiplier can graduate into a proper
combination with a correlation discount:

```
P_combined  =  max(pA, pB)  +  k * min(pA, pB) * (1 - max(pA, pB))
```

`k = 1` is exactly noisy-OR and assumes full independence. `k = 0` means
"just take the better detector". **`k` is the correlation discount, and it
should be measured per tier rather than chosen** - which is the same
discipline `DETECTOR_EVIDENCE` already follows.

## 7. What would make this wrong

Recorded now, so it is not rationalised later:

- **If corroborated findings are not more often real** in the corpus, the
  premise is false and nothing should be built.
- **If matching produces false pairs** - two findings joined that are not
  about the same fact - corroboration amplifies noise instead of signal, and
  is worse than nothing.
- **If only one pair ever fires in practice**, the machinery is not worth its
  complexity and a note in the report ("the host audit and the scan agree")
  would deliver the same value.

## 8. The one-sentence answer when somebody asks about Shannon

> Shannon proves a finding by exploiting it, which needs a running
> application, a sandbox and about an hour. Sentinel measures how often each
> detector is right and ranks by expected loss, which runs on static source
> in seconds. Same problem, opposite trade-off - and both of us refuse to let
> an unproven model finding fail a build.

## 9. Licence note

Shannon is **AGPL-3.0**. Reading it for ideas is fine. Copying code from it
into this project would place this project under AGPL as well. Nothing here
is derived from their source; this document is written from their public
README.
