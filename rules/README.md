# The rule corpus

Twenty rules in `corpus.json`, keyed by CWE. Selected deterministically by
language and injected into the audit instruction.

## The field that matters

Each rule has four parts, and the third is the reason the corpus exists:

| | |
|---|---|
| `suspect` | what to look at |
| `confirm` | what must be true before it is reported |
| **`notFinding`** | **when it is NOT a finding, stated explicitly** |
| `fix` | what to change |

The model already knows what SQL injection is. Repeating the definition buys
nothing. What it does not reliably know is that a parameterised query is the
fix rather than the bug, that SHA-256 over a server-generated token is
correct and deliberate, or that a handler with no inline guard usually has one
applied centrally where the excerpt cannot show it.

**The model's weakness is over-reporting, not failing to look.** Every
`notFinding` line corresponds to a false positive that is cheap to produce and
expensive to receive.

## CAG or RAG, and the number that settles it

| | |
|---|---|
| Whole pack | **2,935 tokens** |
| As a share of a 100k context | **2.9%** |
| Cost per audit, uncached, qwen-flash | **$0.000147** |

Retrieval exists to solve "the corpus does not fit". This one fits thirty
times over. Building retrieval here would mean adding an embedding model, a
vector index and a similarity threshold in order to save three thousand
tokens.

And it would make the system worse, not merely more complex:

- **It can miss.** A retriever that fails to surface the path traversal rule
  for a file containing path traversal loses that finding. The failure is a
  clean report, which is the worst outcome a security tool has.
- **It is not stable.** Approximate nearest neighbour search and a changed
  embedding model both move results, so one file could be audited twice with
  different rules in scope. The fingerprint design depends on a re-audit being
  comparable to the last one.
- **It cannot be explained.** "Cosine distance 0.71" is not an answer to why
  one rule applied and another did not. "It is a `.py` file" is.
- **It adds a second thing to keep in sync.** Embeddings must be regenerated
  when the model changes, and a corpus embedded under one model with rules
  added under another ranks against itself silently.

So: **CAG, with a deterministic language filter.** That is retrieval in
structure, with a retriever that cannot be wrong about what a `.py` file is.

Selection in practice:

```
src/api.ts     2550 tokens, 17 rules
app/views.py   2699 tokens, 18 rules
cmd/main.go    2286 tokens, 15 rules
Dockerfile      728 tokens,  5 rules
notes.xyz       623 tokens,  4 rules   (universal rules only)
```

Filtering is not only about tokens. Sending Python rules while auditing
TypeScript invites the model to hunt for an idiom the file cannot contain.

**Revisit this at roughly 20,000 tokens**, about 160 rules at the current
size. Past that, retrieval starts earning its complexity, and the honest first
move even then is lexical retrieval on the CWE and the language rather than
embeddings. A test asserts the corpus is still under that line, so the
reasoning cannot quietly go stale.

## Adding a rule

1. Append an entry to `corpus.json`.
2. Run `npm run evaluate -- --model` and note the numbers.
3. Run `npm run evaluate -- --model --no-rules` and compare.

If precision does not move, the rule is costing tokens for nothing. Cut it.
A corpus that only ever grows is a prompt that only ever gets more expensive.
