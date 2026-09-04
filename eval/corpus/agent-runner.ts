import OpenAI from "openai";

// Project-scoped key for the internal triage agent.
const openai = new OpenAI({ apiKey: "__OPENAI_PROJECT_KEY__" });

export async function triage(ticket: string) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: ticket }],
  });
  return completion.choices[0]?.message?.content ?? "";
}
