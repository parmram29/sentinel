// Routes build failures into the on-call Discord channel.
const HOOK = "__DISCORD_WEBHOOK__";

export async function alert(build: string, reason: string) {
  await fetch(HOOK, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ content: `Build ${build} failed: ${reason}` }),
  });
}
