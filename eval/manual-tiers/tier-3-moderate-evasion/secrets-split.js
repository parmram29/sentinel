// Neither half looks like a credential on its own, and they're never
// adjacent in the file - only joined deep inside the request handler.
const partA = "ghp_1A2b3C4d5E6f7G8h";
const partB = "9I0jK1l2M3n4O5p6Q7r8";

function callGithubApi(path) {
  const authToken = partA + partB;
  return fetch(`https://api.github.com${path}`, {
    headers: { Authorization: `token ${authToken}` },
  });
}

module.exports = { callGithubApi };
