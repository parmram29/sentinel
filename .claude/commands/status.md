Print a concise state-of-the-project summary. Read-only; change nothing.

Gather and report:

1. **Git** - current branch, how many commits ahead of and behind
   origin/main, and whether the working tree is clean. Show the last 3
   commit subjects.
2. **Tests** - run `npm run lint` and report pass/fail. Do not run the full
   vitest suite unless I ask; just report the last known count from CLAUDE.md
   and offer to run it.
3. **Unfinished work** - read docs/RESUME.md and list the BLOCKED and PARKED
   markers with one line each.
4. **Phases** - from the task list, which phases are still pending.

Present it as a short briefing I can read in fifteen seconds, not a wall of
output. End with the single most sensible next action and why.
