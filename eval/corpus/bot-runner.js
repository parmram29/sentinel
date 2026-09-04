// Long-running task that comments on stale issues.
const { Octokit } = require("@octokit/rest");

const octokit = new Octokit({ auth: "__GITHUB_SERVER__" });

async function nudge(owner, repo, issueNumber) {
  await octokit.issues.createComment({
    owner,
    repo,
    issue_number: issueNumber,
    body: "This issue has been quiet for 90 days.",
  });
}

module.exports = { nudge };
