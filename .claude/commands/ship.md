Run the pre-commit checks, then commit and push, following the rules in CLAUDE.md.

Steps, in order. Stop and report if any step fails rather than pushing anyway.

1. `npm run lint` - must pass.
2. `npx vitest run` - must pass. (The 138 database tests skip without
   DATABASE_URL; that is expected, not a failure.)
3. Scan the staged changes for AI-watermark characters (em dash, en dash,
   curly quotes, ellipsis character, non-breaking space, multiplication
   sign). If any are found in code, docs, or the commit message, fix them
   before committing.
4. If any `RESUME(...)` marker was added or removed, run
   `npm run resume -- --write` and stage the regenerated docs/RESUME.md.
5. Commit, authored `Mark Ramcharran <markramcharran2002@gmail.com>`, with a
   message that says what changed and why. Let the harness add its own
   trailers.
6. `git push -u origin claude/sentinel-config-check-cc839w`, retrying with
   exponential backoff only on network errors.
7. If no open PR exists for the branch, open a draft one.

Before doing any of this, tell me in one or two sentences what is about to be
committed, so I can stop you if it is wrong. Arguments after /ship, if any,
are the commit subject.
