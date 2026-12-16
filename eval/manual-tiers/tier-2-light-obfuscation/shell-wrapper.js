const { exec } = require("child_process");

// Innocuous-sounding helper - nothing in the name suggests it shells out
// with attacker-controlled input.
function runTask(taskName) {
  return new Promise((resolve, reject) => {
    exec(`/opt/tasks/${taskName}.sh`, (err, stdout) => {
      if (err) return reject(err);
      resolve(stdout);
    });
  });
}

// Called directly from a request handler with the client-supplied task name.
async function handleRunTask(req, res) {
  const output = await runTask(req.query.task);
  res.send(output);
}

module.exports = { runTask, handleRunTask };
