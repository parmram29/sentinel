import Anthropic from "@anthropic-ai/sdk";

// Condenses a support thread before it reaches a human.
const client = new Anthropic({ apiKey: "__ANTHROPIC_KEY__" });

export async function summarise(thread: string) {
  const message = await client.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 512,
    messages: [{ role: "user", content: `Summarise this thread:\n\n${thread}` }],
  });
  return message.content;
}
