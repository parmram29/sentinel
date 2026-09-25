

export const ALLOWED_COMMANDS: readonly string[] = [
  "npm audit",
  "npm audit --json",
  "npm outdated",
  "npx snyk test",
  "pip-audit",
  "pip-audit --json",
  "bandit -r .",
  "semgrep --config auto .",
  "trivy fs .",
  "git log --oneline -20",
  "git diff HEAD",
  "cat package.json",
  "cat requirements.txt",
  "cat pyproject.toml",
  "cat Pipfile",
  "cat Gemfile",
  "cat go.sum",
  "cat go.mod",
  "ls -la",
  "ls",
];


const SHELL_METACHARS = /[;&|`$(){}<>\\!#\n\r'"]/;

export function isCommandAllowed(command: string): boolean {
  // Collapse internal whitespace so "npm  audit" is the same command as
  // "npm audit", rather than a way to miss the comparison.
  const t = command.trim().replace(/\s+/g, " ");
  if (SHELL_METACHARS.test(t)) return false;

  // EXACT. Not startsWith. See the note above on what the prefix form
  // permitted, and 3.14 for how a command with a variable part is handled
  // instead.
  return ALLOWED_COMMANDS.includes(t);
}
