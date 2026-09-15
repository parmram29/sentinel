# Hermes: running a local model in the audit path

Status: **it fits and runs locally, but slowly - so ladder it, do not reject
it.** The original verdict was "rejected", built on 4 GB of RAM. The machine
actually has 16 GB, so the model fits with headroom. The CPU (Celeron N4120,
no AVX2) and the eMMC storage are now confirmed and unchanged, so local
inference is slow: fine for a single audit or an offline demo, too slow for the
100-case evaluation. The call is to run it where slow-but-free-and-private is
worth it and send the evaluation and batches to a cloud tier - which is exactly
what `MODEL_LADDER` is for.

Read the verdict, then the plan.

---

## The verdict: it fits and runs, slowly

The first draft guessed the machine from a model-number lookup and got the RAM
wrong. `lscpu`, `lsblk` and `dmidecode` on the real machine settle every row:

| | Confirmed | What it means |
|---|---|---|
| RAM | **16 GB DDR4 SODIMM**, one slot, 32 GB max, 2400 MT/s | a ~6 GB model fits with headroom |
| CPU | **Intel Celeron N4120**, 4 cores @ 1.1 GHz (2.6 turbo), **no AVX/AVX2** | runs on fallback kernels, ~1-3 tok/s at 8B |
| Storage | **64 GB eMMC** (`mmcblk0`), 23 GB free on `/` | model file fits; load is slow; it is eMMC, not SSD |
| GPU | Intel UHD 600, integrated | not usable for CPU-model inference here |
| OS | Kali kali-rolling, kernel `6.18.12+kali-amd64`, x86_64 | |

**Memory - solved.** Hermes 3 at 8B, Q4_K_M, is about 4.9 GB of weights plus
0.5 to 1 GB of KV cache, so close to 6 GB. Against 16 GB, with Kali's desktop,
Postgres, Node and a browser also resident, that fits with real headroom, and
32 GB is on the table for a larger build later. This is the blocker that closed
the case, and it is false on this hardware.

**Instructions - no AVX2, confirmed, and it sets the speed.** The flag list has
`sse4_2`, `aes` and `sha_ni` but no `avx` of any kind. llama.cpp and Ollama run
without it, on fallback kernels, at a fraction of the throughput a vector-
capable CPU gets. This is now the real constraint: not whether it runs, but how
fast.

**Storage - eMMC, and it fits.** 23 GB free holds a 5 to 6 GB model with room
to spare. eMMC makes the one-time model load slow and is not something to swap
onto, but at 16 GB there is little swap pressure, so this is a caveat, not a
blocker.

### What the speed adds up to

An 8B model on this CPU runs at roughly one to three tokens per second. A
Sentinel report is 1,500 to 3,000 output tokens:

| | Per audit | 100-case evaluation |
|---|---|---|
| deepseek-v4-pro (cloud) | seconds | about an hour |
| 8B local on this CPU | 8 to 50 minutes | 20 to 80 hours |

So the split is clean and it is the whole point of the ladder:

- **A single audit, or an offline / no-cloud demo:** local is fine. Minutes,
  free, and nothing leaves the machine. A 3B build cuts the time further at a
  real accuracy cost that the evaluation would then have to show.
- **The 100-case evaluation, and 40-file batches:** cloud. The evaluation is
  what gives a model claim its meaning, and 20 to 80 hours is not a sitting, so
  it runs against a cloud tier and stays reproducible.

### What to do next

1. `ollama pull` an 8B Hermes build (or a 3B first, to feel the speed), and
   time one audit by hand - the real number beats the estimate.
2. Wire it as the local rung of `MODEL_LADDER`: small/interactive/offline work
   local, evaluation and large batches to cloud. The three code changes in the
   configuration section below (pricing 0/0, provider prefix, forced-tool-call
   probe) are all it needs.
3. Keep Qwen/DeepSeek/Anthropic configured as the cloud rungs - one `.env` line
   away throughout, which is the point of the provider layer.

**The decision is the deliverable, and it is not "yes" or "no" but "where".**
The first draft declined on a memory number that was wrong; the honest verdict
on the real hardware is that the model fits and runs, the CPU makes it slow, and
a ladder is exactly the tool for "slow-but-free here, fast-and-measured there".

### Why this document stays, and switches per machine

This file is kept on purpose, and not only as a record of a wrong guess:

- **The machine is not forever.** The verdict is a property of the hardware, not
  the project. On a 4 GB box it is "cloud only"; on this 16 GB one it is
  "measure the local path"; on a future box with a GPU it is "run it locally by
  default." The arithmetic here is what you re-run each time the hardware
  changes, and the answer is allowed to change with it.
- **The model layer is built to switch, per machine.** Selecting local versus
  cloud is a `.env` change, not a code change: `AI_PROVIDER` plus the base URL
  and `MODEL_LADDER` (see the configuration section below). The intent is that
  whichever machine you are on picks the model that suits it - Ollama/Hermes
  locally where the RAM and CPU allow, Qwen or DeepSeek or Anthropic in the
  cloud otherwise - and the ladder can even split within one run: small files
  local, large files cloud. Nothing downstream (scoring, ledger, guard events,
  UI) knows or cares which served a given audit.
- **The facts here are yours to correct.** The hardware rows above are filled
  from whatever the machine reports; when you run `lscpu`/`lsblk`, or move to a
  different box, update them and re-read the verdict. The document is meant to
  be edited, not frozen.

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
