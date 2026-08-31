# The evaluation corpus

```
npm run evaluate              score the deterministic detectors
npm run evaluate -- --verbose list every miss and every false positive
npm run evaluate -- --model   include the language model (needs a key, costs money)
```

## Why this exists

Before this, the honest answer to "how accurate is Sentinel?" was that
nobody knew. It found things, and whether those things were real, and what it
missed, was unmeasured. That is not a defensible position for a security
tool, and it is the first question a reviewer asks.

Three numbers now answer it:

| | means | what a bad score costs |
|---|---|---|
| **Precision** | of what it reported, how much was real | noise; developers mute the tool, and a muted scanner has an effective recall of zero |
| **Recall** | of what was really there, how much it found | false confidence, which is worse: a clean report on vulnerable code is not neutral, it is reassuring |
| **F1** | harmonic mean of both | it refuses to let a tool score well by being excellent at one and useless at the other |

## Current score

Deterministic detectors, 25 files:

```
true positives   7
false positives  0
false negatives  0

precision  100.0%
recall     100.0%
F1         100.0%

clean files left alone   12 of 12
```

**Read that with the caveat attached.** The corpus was written by the same
person who wrote the detectors, which is the standard weakness of a self-made
benchmark. A perfect score means the detectors handle the cases someone
thought to write down, not that they handle everything. What the number is
genuinely good for is **regression**: `evaluate.test.ts` enforces a floor of
0.9 on both precision and recall, and zero false positives on clean files, so
a change that makes detection worse fails CI instead of being discovered
months later.

The model is excluded by default, for three reasons: it is non-deterministic
so a single figure is a sample rather than a fact; it costs money and needs a
key, so it cannot run on every pull request; and when a number moves you want
the cause to be this repository rather than a vendor changing something.

## How a case is scored

A finding matches a label when **the CWE identifiers are equal** and **the
reported line is within 3 lines of the labelled one**.

Both halves matter. Drop the CWE and "something is wrong here" on the right
line scores as a hit, which rewards vagueness. Drop the line and reporting a
SQL injection anywhere in a file that contains one scores as a hit, which
rewards guessing the file's theme. The 3-line tolerance is there because a
reviewer can reasonably place a finding on an assignment or on the statement
that uses it, and those are the same finding.

A label can only be claimed once, so reporting the same issue four times is
one true positive and three false positives. Otherwise repetition would be a
scoring strategy.

## The clean files are the important half

Twelve of the twenty-five files are expected to produce **nothing**. They are
the things that look like findings and are not:

- `env-config.js` reads every credential from `process.env` — the pattern the
  tool recommends, so flagging it would penalise the fix
- `SETUP.md` documents `postgres://user:password@localhost/dev`
- `lockfile-fragment.json` is full of `sha512-` integrity hashes
- `fixtures.ts` has UUIDs, a git SHA and an MD5 digest
- `checkout-test.js` uses a Stripe **test** key
- `users-repo-safe.js`, `archive-safe.py`, `hashing-safe.py`,
  `reset-token-safe.js` are the correct versions of vulnerable cases

Detecting an AWS key is easy. Staying quiet about a lockfile hash is what
decides whether the tool survives contact with a real repository.

Two of these were not hypothetical. The first evaluation run scored 85.7%,
and both failures were real:

- `SETUP.md` was reported as a leaked database credential, because the DSN
  rule could not tell a documentation example from a real one. Every getting
  started guide would have tripped it.
- The Slack webhook in `alerting.ts` was **missed**, because a blanket
  "ignore anything starting with https" suppressed it. Two individually
  reasonable rules combining into a silent gap — and webhooks are bearer
  credentials that happen to be shaped like links.

Neither was found by reading the code.

## Adding a case

1. Put the file in `corpus/`.
2. Add an entry to `labels.json` — an array of expected findings, or `[]` if
   the file should produce nothing.
3. Run `npm run evaluate -- --verbose`.

`loadCorpus` refuses to run if a corpus file has no label entry, or if a
label names a file that is not there. Either would silently stop a case being
measured, which is worse than an error.

## Credentials in the corpus

The corpus files contain **placeholders** — `__AWS_KEY__`, `__STRIPE_LIVE__`
— which `src/eval/corpus.ts` substitutes at load time. What reaches the
detector is byte-identical to a file with a committed key in it. What is
stored in git contains no credential at all.

This is not optional tidiness. GitHub push protection already rejected one
commit here, correctly, over test fixtures. It offers a one-click override,
and taking it is the habit that eventually lets a real key through — the
override looks the same whether the string is fake or not. Substitution
preserves line numbers exactly, so the labels stay correct.
