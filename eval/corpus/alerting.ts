// Posts deploy notifications into the engineering channel.
const WEBHOOK = "__SLACK_WEBHOOK__";

export async function notify(message: string) {
  await fetch(WEBHOOK, {
    method: "POST",
    body: JSON.stringify({ text: message }),
  });
}
