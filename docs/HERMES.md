# Hermes: running a local model in the audit path

Status: **rejected on the target hardware, and the arithmetic is below.** Kept
because the decision and its numbers are worth more than the feature would
have been, and because the same reasoning applies to any machine somebody
tries this on next.

The plan that follows is correct for a machine with the memory to run it.
Read the verdict first.

---

## The verdict: this laptop cannot run it

Target machine, HP 14-dq0051dx:

| | |
|---|---|
| CPU | Intel Celeron N4120, 4 cores, Goldmont Plus |
| RAM | 4 GB |
| Storage | 64 GB eMMC |
| GPU | Intel UHD 600, integrated |

Three independent blockers, any one of which is enough.

**Memory. The model does not fit.** Hermes 3 at 8B, quantised to Q4_K_M, is
about 4.9 GB of weights before any context window. Add roughly 0.5 to 1 GB of
KV cache at a useful context length and the requirement is close to 6 GB. The
machine has 4 GB in total, of which Kali's desktop, Postgres, Node and a
browser are already using a good share. There is no quantisation that closes a
gap that size: Q2 would fit and would produce output not worth measuring.

**Instructions. No AVX2.** Goldmont Plus has SSE4.2 and no AVX at all.
llama.cpp and Ollama both run without it, on fallback kernels, at a fraction
of the throughput they get on a CPU with the vector instructions. This is a
constant-factor penalty on top of a CPU that was slow to begin with.

**Storage. eMMC.** A 5 GB model file is a large fraction of a 64 GB drive that
already holds Kali, its tooling and node_modules. Worse, once memory runs
short the machine swaps, and swapping onto eMMC is both extremely slow and
genuinely bad for the drive's lifespan.

### What that adds up to

Even at 3B, which is small enough to load and too small to do this job, a
realistic figure on this CPU is one to three tokens per second. A Sentinel
report is 1,500 to 3,000 output tokens:

| | Per audit | 100-case evaluation |
|---|---|---|
| deepseek-v4-pro (cloud) | seconds | about an hour |
| 3B local on this laptop | 8 to 50 minutes | 20 to 80 hours |

The evaluation is the thing that gives a model claim its meaning, and on this
hardware it cannot be run in a sitting. A number nobody can reproduce is not
evidence.

### What to do instead

Keep the cloud models. The laptop is a perfectly good **client** and a
perfectly good **scanner host** - which is what phases 9, 10 and 11 make it,
and none of them needs a GPU. Auditing costs cents.

**The rejection is itself worth writing up.** Stating a requirement,
computing it against real hardware, and declining on the numbers is
engineering; downloading a model and discovering it thrashes is not. The
paragraph above is the deliverable.

If a genuinely cheap negative result is wanted later, the honest cheap version
is to run `qwen2.5-coder:1.5b` over **five** corpus cases rather than a
hundred, and report the shape failures and the precision with the interval
that five cases actually supports - which is very wide, and should be shown as
such.

---

The rest of this document is the plan for a machine that can run it: 16 GB of
memory, or any discrete GPU with 8 GB of VRAM.

The goal is to run an open-weights model on the Kali machine and have Sentinel
audit through it, instead of - or alongside - a cloud provider. Qwen and
DeepSeek stay configured as the fallback while this is proven.

---

## What Hermes actually is

Hermes is a family of open-weights models fine-tuned by Nous Research on top
of base models (Llama and Qwen bases, depending on the release). It is a
**model**, and it is worth being precise about that, because the plan changes
completely depending on which of these you believe:

| It is | Consequence |
|---|---|
| A model you run yourself | Serve it with Ollama or llama.cpp, call it over HTTP. This is the real one. |
| An agent framework | There is nothing to install that plans or acts on its own. |
| A system that learns from your data | It does not. Weights are fixed at download. |

There is **no `hermes learn --data findings.json`**. Nothing in the Hermes
distribution trains itself on your scan results. Changing what the weights
know means fine-tuning: a labelled dataset, LoRA adapters, and a GPU, which is
a separate project rather than a step in this one.

What genuinely does make the model better at Sentinel's job, and already
exists here:

- **the rule pack** (8b, 8c) - retrieved deterministically and put in the
  prompt, which is the CAG-not-RAG decision already argued in the source;
- **the corpus** in `eval/` - 100 labelled cases, so any claim about a model
  is measured rather than asserted.

That is the version of "learning from your own findings" that can be defended
in a report, and it does not need a GPU.

---

## The integration is a configuration change, not a rewrite

The roadmap this came from proposed deleting the Qwen provider, editing an
`ai-providers.ts`, and replacing an endpoint constant. None of that is
necessary, and there is no `ai-providers.ts` in this project.

`AI_PROVIDER=qwen` is not "the Qwen provider". It is **the OpenAI-compatible
client**, with a base URL that is already a setting
(`src/server/01-config/models.ts`, and the file documents this path in its own
header). Ollama serves an OpenAI-compatible API. So:

```
AI_PROVIDER=qwen
QWEN_BASE_URL=http://localhost:11434/v1
QWEN_API_KEY=ollama            # any non-empty string; Ollama ignores it
AUDIT_MODEL=hermes3:8b         # whatever `ollama list` prints
PUBLIC_MODEL=hermes3:8b
MODEL_LADDER=hermes3:8b
```

Three things must be done alongside those lines, and each one is a real bug if
it is skipped:

1. **Add the model to `PRICING` with input 0 and output 0.** Local inference
   costs nothing, and the budget governor will otherwise refuse audits over
   money that is never spent.

2. **Add its name prefix to `OPENAI_COMPATIBLE_PREFIXES`** in
   `01-config/env.ts` - today that list is `["qwen", "deepseek"]`, and
   `providerFor()` routes anything else to Anthropic. A model called
   `hermes3:8b` would be sent to `api.anthropic.com`. Renaming the model to
   start with `qwen` also works and is worse: every log line and every stored
   finding would then claim a vendor that did not serve it.

3. **Check forced tool calling.** `supportsForcedToolCall()` decides between a
   provider-enforced schema and JSON mode. Ollama's support varies by model
   and version, and JSON mode is the weaker guarantee - it is what cost 5 of
   100 cases in the DeepSeek measurement. `npm run probe` answers this before
   anything is committed.

---

## Hardware, honestly

A laptop running Kali, Postgres, a browser and the dev server is not a
serving rig. Rough working figures for a quantised GGUF at Q4:

| Size | RAM for weights | Verdict |
|---|---|---|
| 3B | about 2 GB | Fits almost anywhere, too weak for this job. |
| 8B | about 5-6 GB | The target, and it needs 16 GB in the machine. |
| 14B | about 9-10 GB | Tight, and slow without a GPU. |
| 70B | about 40 GB | Not happening. |

**Check the memory before downloading anything.** `free -g` and the table
above settle it in one line, and the verdict at the top of this file is what
happens when they do not agree.

CPU-only inference on an 8B model is measured in seconds per audit, not
milliseconds, and that assumes AVX2. That is acceptable for a demo and
painful for a 40-file batch, which is exactly what `MODEL_LADDER` exists to
arbitrate: small files locally, large ones to a cloud tier, or a hard
local-only setting when offline.

---

## The part that makes this a capstone result rather than a swap

Sentinel can **measure** a model change. Almost nothing else in this project
can be measured that cleanly, and this is the strongest reason to do the work.

```bash
npm run evaluate -- --model
```

100 labelled cases, precision and recall with Wilson intervals. Run it against
each model and the comparison is a table with confidence intervals rather than
an opinion:

| Model | Precision | 95% CI | n |
|---|---|---|---|
| qwen-plus | 43.8% | 35.3 - 52.7 | 121 |
| deepseek-v4-pro | 51.5% | 41.7 - 61.2 | 97 |
| hermes (local) | to be measured | | |

The two rows that exist already **overlap**, and each interval contains the
other's point estimate - the samples cannot tell those two models apart. A
local model landing anywhere in that band would be a genuinely interesting
result: comparable accuracy, no cloud, no per-token cost, no code leaving the
machine.

If it lands well below, that is also a result, and the honest report says so.

**`DETECTOR_EVIDENCE.model` in `src/lib/risk.ts` must then be updated to the
measurement for whichever model actually runs.** A reliability figure measured
on a model no longer in the path is not conservative, it is wrong, and it
feeds the ranking of every finding.

---

## On Docker

Worth doing eventually. The draft Dockerfile in the source roadmap has
problems worth naming before anybody runs it:

- `FROM kali-linux:latest` is not a published image. The real one is
  `kalilinux/kali-rolling`.
- Installing Node through `nvm` in a Dockerfile does not work as written -
  nvm is a shell function sourced per shell, so a later `RUN` layer has no
  `node` on PATH. Use `FROM node:22` for the app, or the NodeSource apt repo.
- `git clone git@github.com:...` needs an SSH key inside the build. Copy the
  working tree instead.
- **`COPY .env` bakes the provider key and the database password into an image
  layer**, where they survive deletion and travel with the image. This project
  already refuses that pattern in `.dockerignore` and `DEPLOY.md` - secrets are
  passed at run time.
- `CMD ["sh", "-c", "npm run dev && hermes.sh"]` never starts Hermes: the dev
  server does not exit. Two containers in compose, or a supervisor.

Ollama publishes its own image and speaks HTTP, so the natural shape is a
second service in the existing `docker-compose.yml`, with
`QWEN_BASE_URL=http://ollama:11434/v1` - not a second process inside the app
container.

---

## Order of work

1. `ollama pull` a Hermes 8B build on the Kali machine and time one audit by
   hand.
2. `npm run probe` against it - forced tool call, or JSON mode.
3. The three code changes above: pricing, prefix, and whatever probe reports.
4. `npm run doctor` - it makes the real audit request against the real ladder,
   so it either works end to end or says why.
5. `npm run evaluate -- --model` and record the interval.
6. Update `DETECTOR_EVIDENCE` if this becomes the model that runs.
7. Only then consider Docker and compose.

Steps 1 to 5 are an evening. Nothing before step 5 needs any code deleted, and
Qwen and DeepSeek remain one `.env` line away throughout - which is the point
of having built the provider layer this way.
