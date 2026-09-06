# The maths behind Sentinel

Three pieces, and they build on each other. Each one replaced something that
was previously a guess.

| | Replaces | Where |
|---|---|---|
| **Wilson score intervals** | quoting `100%` from 7 samples as a fact | `src/lib/statistics.ts` |
| **Expected loss** | ordering findings by a severity word | `src/lib/risk.ts` |
| **0/1 knapsack** | auditing files in whatever order the diff listed | `src/lib/allocate.ts` |

The order matters: the interval feeds the risk score, and the risk score is
what makes an allocation worth optimising.

---

## 1. Confidence intervals: what the evaluation is entitled to claim

### The problem

The evaluation harness reported:

```
true positives   7
false positives  0
precision        100.0%
```

**"100%" is a point estimate from seven observations**, presented as a
property of the detector. It is not. It is one small sample.

The right question is not "what was the rate" but *"what rates are consistent
with having seen 7 out of 7"*. That answer is a range, and quoting the top of
it is the same overclaim this project criticises a language model for.

### Why the textbook formula fails here

The normal approximation, or Wald interval, is what most people reach for:

$$\hat{p} \pm z\sqrt{\frac{\hat{p}(1-\hat{p})}{n}}$$

At $\hat{p} = 1$ the square root is zero, so the interval is $[1, 1]$. Seven
correct answers and it reports **absolute certainty with zero width**. It
collapses identically at $\hat{p} = 0$, and at small $n$ it happily returns
bounds below 0 or above 1, which are not probabilities.

A perfect score is exactly what a detector will most often produce on a small
corpus, so this is not an edge case here. It is the normal case.

### The Wilson interval

Wilson (1927) inverts the test rather than approximating the estimate. Instead
of asking which values sit near $\hat{p}$, it asks *for which true $p$ would
observing $\hat{p}$ not be surprising*, and solves that for $p$:

$$\text{centre} = \frac{\hat{p} + \frac{z^2}{2n}}{1 + \frac{z^2}{n}}
\qquad
\text{half} = \frac{z}{1 + \frac{z^2}{n}}\sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}$$

Two properties fall out, and both matter:

- **It never collapses.** The $\frac{z^2}{2n}$ term pulls the centre off the
  boundary, so 7/7 gives a centre near 0.82 and real width around it.
- **It stays in $[0,1]$.** The bounds are roots of a quadratic in $p$ that
  cannot leave the unit interval.

### What it does to our own numbers

```
7 of 7    ->  95% CI [0.646, 1.000]     "at least 65%", not "100%"
70 of 70  ->  95% CI [0.948, 1.000]     same score, ten times the evidence
```

**That comparison is the argument for a bigger corpus, in numbers rather than
as an intuition.** The detector did not improve between those two lines; the
evidence did.

### The argument was then acted on

The corpus grew from 25 cases to 100, and the secret detector went from 7
observations to 36:

```
before   precision 100.0%   95% CI [0.646, 1.000]   n=7
after    precision 100.0%   95% CI [0.904, 1.000]   n=36
```

The score is identical. The defensible claim moved from "at least 65%" to
"at least 90%" because nothing except the evidence changed.

Growing it also surfaced **three defects that had been in the detector since
it was written**, all of which had survived review: `DB_PASSWORD` never
matched (`\b` treats an underscore as a word character, so there was no
boundary before `PASSWORD`); quoted JSON keys like `"ClientSecret"` were
invisible to the assignment pattern; and Discord and Teams webhooks were
named as credentials in the ignore-list exemption while no rule existed to
detect them - an exemption protecting a detector nobody had written.

The original 25 cases happened to use bare names like `clientSecret`, so
nothing ever exercised a prefix. **That is the argument for a corpus that is
varied, not merely larger**, and it is a different argument from the interval
one above.

`npm run evaluate` now prints the interval, and says plainly that the
defensible claim is the lower bound.

### How it is verified

Three independent ways, because testing a formula against its own
implementation proves nothing:

1. Against published reference values for seven cases.
2. Against algebraic properties any correct implementation must have:
   symmetry under swapping successes and failures, narrowing with $n$,
   widening with confidence, containing the point estimate.
3. **A 4,000-run Monte Carlo coverage simulation**, which is the actual
   definition of a 95% interval. A formula can look right and fail this;
   nothing else would catch a transposed term.

---

## 2. Expected loss: what to read first

### The problem

Findings were ordered by severity word. That cannot answer "which of these
four CRITICALs first", and worse, it treats two very different claims as
equal:

- a committed AWS key, matched against a published issuer prefix
- a possible SQL injection, in the opinion of a language model

Both may be labelled CRITICAL. One is a fact.

### The model

$$\text{risk}(f) = P(\text{real} \mid \text{detector}) \times \text{impact}(\text{severity}) \times \text{exposure}(f)$$

**$P(\text{real})$ is measured, not asserted.** It is the Wilson *lower bound*
of what that detector actually did on the labelled corpus. The lower bound is
the point: a detector with one lucky correct answer has a raw precision of
1.0, identical to one with a hundred. The lower bound separates them - 0.21
against 0.96 - so a detector **earns** its ranking as evidence accumulates.

This is the same construction used to rank items by rating when some have very
few votes, and the mirror image of an upper confidence bound in bandit
problems, with the sign flipped because here optimism is the dangerous
direction.

**Impact is geometric, not linear:**

```
INFO 1    LOW 4    MEDIUM 16    HIGH 64    CRITICAL 256
```

A linear 1-5 scale would let five MEDIUMs outweigh one CRITICAL. Remote code
execution is not five verbose error messages. Severity is already a rough log
scale of consequence, so the numeric scale should be exponential to match.

**Exposure is deliberately weak.** Reachability needs a call graph and taint
analysis, which this project does not have. So it is a few honest multipliers
on a request path, in changed code, in test code - each within a factor of
two of 1.0. It nudges an ordering; it does not pretend to be an analysis.

### The result that came out wrong, and was right

The expectation was that this would reproduce the hand-written rule in the
GitHub integration: only a `certain` finding may fail a build. **The test
asserting that failed:**

```
certain HIGH        P 0.646 x impact  64  =  41.3
probable CRITICAL   P 0.210 x impact 256  =  53.8
```

Impact quadruples per severity step, so certainty would need to be more than
4x stronger to overcome one step. It is about 3x.

**And the ordering is correct.** A one-in-five chance of something
catastrophic deserves attention before a two-in-three chance of something
merely serious. That is what an expectation means. Tuning a constant until the
original assertion passed would have been fitting the model to a guess.

### Then it crossed back over, on its own

When the corpus grew, the secret detector's lower bound rose from 0.646 to
0.904 and the same comparison reversed:

```
certain HIGH        P 0.904 x impact  64  =  57.9
probable CRITICAL   P 0.210 x impact 256  =  53.8
```

**No constant was touched.** 0.904 / 0.210 is 4.3x, which finally clears the
4x that one severity step costs.

This is the construction doing precisely what it was built to do. A detector
is meant to *earn* its ranking as evidence accumulates, and both orderings
were correct for the evidence available at the time. A score that could not
change its mind when the evidence changed would not be worth computing.

The margin is narrow and the code says so: the ordering would flip back if
the model were ever measured above about 0.23. **And none of this disturbs
`blocksMerge()`**, which keys on evidence rather than on the score, so the
distinction the original failure exposed survives the reversal intact.

What the failure actually exposed is that **two different questions had been
run together**:

| Question | Criterion | Why |
|---|---|---|
| What do I read first? | maximise expected loss | being wrong costs seconds of a reader's time |
| What may block a merge? | an evidence threshold | being wrong costs somebody else their afternoon |

Expected loss is symmetric about who pays. Blocking is not - the cost of the
error lands on a person who did not choose to take the risk. So `blocksMerge()`
is a separate rule, thresholded on evidence and **explicitly not on severity**:
a MEDIUM the tool can prove blocks, a CRITICAL it is guessing at does not.

---

## 3. Knapsack: which files to audit

### The problem

A pull request changes fifteen files; the budget pays for nine. The code took
them in arrival order and stopped when the budget refused - so the deciding
factor was effectively alphabetical.

### The formulation

This is the **0/1 knapsack problem**:

$$\max \sum_i v_i x_i \quad \text{subject to} \quad \sum_i w_i x_i \le C, \quad x_i \in \{0,1\}$$

where $w_i$ is estimated token cost, $v_i$ is estimated value, $C$ is the
remaining budget.

**"0/1" is not a detail.** A file cannot be half audited - a model given the
first 60% will confidently report on code it cannot see the rest of - so the
fractional relaxation, where greedy is provably optimal, does not apply.

### Why not greedy

Sort by value per token, take from the top. One line, usually fine, and it has
**no bound on how bad it can be**:

```
capacity 100
A   weight   1   value   2      ratio 2.0
B   weight 100   value 100      ratio 1.0
```

Greedy takes A, then B no longer fits, and stops at **2 out of an available
100**. Nothing about the result announces that it went wrong. Scaled up: a
budget spent on a dozen tiny files while the one that mattered was skipped.

### The algorithm

```
for each item i:
  for c from C down to w_i:
    best[c] = max(best[c], best[c - w_i] + v_i)
```

**The descending inner loop is the entire correctness argument.** Iterating
upward lets `best[c - w_i]` already include item *i*, so the same item can be
taken twice - which silently solves the *unbounded* knapsack, a different
problem with a wrong answer. It is a one-character difference and it does not
throw.

$O(nC)$ time, $O(C)$ space. With costs quantised (rounded **up**, so a plan
never claims something fits when it does not) $C$ stays small and this runs in
microseconds on tens of files.

### How optimality is established

Not by asserting answers for hand-picked inputs, which only proves the code
agrees with whoever wrote the test. Instead: **300 randomised cases compared
against brute force over every subset**. Brute force is obviously correct and
obviously too slow - exactly what a reference implementation should be. That
is also what would catch the ascending-loop bug.

The greedy version is kept in the codebase, exported, purely so a test can
demonstrate it collapsing on the case above. A claim that one algorithm beats
another is worth more when the loser is present and losing.

### The honest limitation

The algorithm is exact given its inputs. **The value estimate is a
heuristic**, and it is the weak part.

Knowing the true value of auditing a file requires auditing it - the thing
being rationed. So value comes from what is free to know first: findings the
deterministic detectors already produced, file size sub-linearly (a file twice
as long holds more boilerplate, not twice the bugs), a discount for vendored
and generated code that nobody will fix, and a premium for paths where
security decisions concentrate.

No amount of exactness in the optimiser improves that estimate. Saying so is
better than presenting the whole answer as rigorous because part of it is.

---

## What a reviewer might ask

**"Why Wilson and not a bootstrap or a Bayesian credible interval?"**
A bootstrap resamples the observed data, and with 7 observations all correct
every resample is also all correct, so it reports zero width - the same
failure as Wald. A Jeffreys credible interval is a reasonable alternative and
gives a similar answer here; Wilson was chosen because it is frequentist,
matches how precision and recall are conventionally reported, and needs no
prior to defend. `smoothedRate()` does use a Jeffreys posterior mean, for the
separate job of a point estimate that behaves at $n=0$.

**"Isn't the impact scale arbitrary?"**
The base of 4 is a judgement and is labelled as one in the code. What is not
arbitrary is that the scale is *geometric*: any linear scale lets a handful of
minor findings outweigh a catastrophic one, which is the wrong answer for any
base.

**"Your P(real) for the model detector is a made-up constant."**
It was: 0.35, deliberately below a coin flip, pessimistic on purpose so the
only way to raise it was to measure rather than edit it.

It has now been measured twice, on paid 100-file runs with the rule pack on.
First against qwen-plus:

```
precision  43.8%   95% CI [35.3%, 52.7%]   n=121
recall     93.0%   95% CI [83.3%, 97.2%]   n=57
```

**The lower bound was 0.353 against a placeholder of 0.35.** The guess was
right to three decimal places, which is luck rather than judgement - but it
does mean nothing in the ranking ever rested on a flattering number.

Then against deepseek-v4-pro, which is the model now in the request path:

```
precision  51.5%   95% CI [41.7%, 61.2%]   n=97
recall     94.3%   95% CI [84.6%, 98.1%]   n=53
```

**The two runs cannot be told apart, and saying so is the result.** The
intervals overlap across a wide band and each contains the other's point
estimate. A 7.7-point gap looks like an improvement and is not evidence of
one at these sample sizes. The defensible claim is "DeepSeek scored higher;
the difference was not significant at $n=97$", and the reason to state it
that way is that the overlapping-interval test is precisely what confidence
intervals are for. Reporting 43.8% to 51.5% as a gain would be using the
point estimates while ignoring the machinery built to stop exactly that.

**The smaller $n$ was itself a finding, and it turned out to be fixable.**
deepseek-v4-pro refused the forced tool call, so it ran in JSON mode, and 5
of 100 files returned output that would not parse. qwen-plus, with a
provider-enforced schema, lost none. At the time that read as a 5% loss of
coverage traded for a precision gain that could not be demonstrated.

The trade was not real. The provider's error said `tool_choice` is
unsupported *in thinking mode* - two features conflicting, not one missing -
and the audit was sending no reasoning parameter at all, so the vendor's
default was settling it. Sending `enable_thinking: false` on the tool path
restores the schema. So the deepseek row above is a measurement of a
configuration that no longer exists, and the next run measures schema
enforced with reasoning off, which is a third model rather than a cleaner
reading of the second.

The shape is unchanged and more interesting than either figure. The model
finds nearly everything and is wrong about as often as it is right when it
speaks. That is the over-reporting the rule pack exists to correct, and it is
why `blocksMerge()` refuses to let a model finding fail a build: at a lower
bound of 0.417 it still sits well below the 0.6 evidence threshold, and it
should.

It also moved the crossover, back the other way. A probable CRITICAL now
outranks a certain HIGH, 64.1 to 57.8, because $0.417 \times 0.6 = 0.250$
clears the 0.23 the previous test had named as the flip point. The test
predicted its own failure and collected on it, which is the only reason the
reversal was read rather than absorbed. The margin is 1.11x and the test
still pins it under 1.15, so the next measurement has to be looked at too.

## CVSS, computed rather than approximated

Dependency findings used to take their severity from a regex over the CVSS
vector, and the code said so plainly:

> rather than reimplementing the CVSS formula and getting it subtly wrong, the
> attack-vector and impact metrics stand in for a rough band

That was a defensible call. It was also costing a factor of four. The
stand-in read `C:H|I:H|A:H` as High, so these two landed in the same band:

```
AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H    unauthenticated remote takeover
AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N    local, needs an existing account
```

The published scores are 9.8 and 4.4. Since `impactOf()` quadruples per
severity step, the band alone moved a finding's rank by 4x, and in one case
by 16x.

`src/lib/cvss.ts` now implements the v3.1 base score:

$$\mathrm{ISS} = 1 - (1-C)(1-I)(1-A)$$

$$\mathrm{Impact} = \begin{cases} 6.42 \times \mathrm{ISS} & \text{scope unchanged} \\ 7.52(\mathrm{ISS}-0.029) - 3.25(\mathrm{ISS}-0.02)^{15} & \text{scope changed}\end{cases}$$

$$\mathrm{Exploitability} = 8.22 \times AV \times AC \times PR \times UI$$

**What made this safe to implement when it was not before.** CVSS has
published answers. Every vector in `cvss.test.ts` has a score NIST publishes,
so the test is an *oracle* rather than a restatement of the implementation.
"Subtly wrong" becomes a failing test instead of a silent drift. A test
written by reading the code would have agreed with any bug in it.

Two details that are easy to get wrong and are pinned by tests. Privileges
Required has **two weight tables**, and the scope-changed one is used when
scope changes, because privileges are worth more when they reach beyond the
vulnerable component. And Roundup is defined in **integer arithmetic**, not as
`ceil(x*10)/10`, because a binary float of 4.000000000000001 rounds to 4.1 and
crosses a band boundary.

Deliberately out of scope: temporal and environmental metrics. They describe a
particular deployment, and this tool is reading a lockfile.

## Exploitation as a separate axis from severity

CVSS says how bad a vulnerability *would* be. It says nothing about whether
anybody is using it, and most published CVEs never are.

CISA's Known Exploited Vulnerabilities catalogue is the other half: confirmed
active exploitation, with remediation deadlines binding on US federal
agencies. It enters the risk score as an exposure multiplier:

$$\mathrm{risk}(f) = P(\text{real} \mid \text{detector}) \times \mathrm{impact}(\text{severity}) \times \mathrm{exposure}(f)$$

with $\mathrm{exposure} \mathrel{*}= 2$ when the CVE is catalogued.

**Why 2 and not more.** Impact quadruples per severity step, so any multiplier
above 4 would let the catalogue silently override the severity scale
altogether. At 2x an exploited HIGH outranks a quiet HIGH and still loses to a
CRITICAL, which is the intended relationship: KEV is evidence about the world,
not a re-rating of the vulnerability. It also keeps exposure inside the
"within a factor of two of 1.0" rule the rest of that function follows.

It is the only exposure factor that is not a heuristic guess from a file path.

**"Does the knapsack actually change anything in practice?"**
On a pull request small enough that everything fits, no - and that is most of
them. It matters when the budget is tight, which is exactly when a bad choice
is expensive. A test demonstrates the case: a 400 KB vendored bundle and a
1.6 KB auth config with a confirmed finding, budget for one. Arrival order
takes the bundle.
