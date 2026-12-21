import OpenAI from "openai";
import { generateText, tool } from "ai";
import { exec } from "child_process";
import { z } from "zod";

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function answer(req, res, db) {
  const question = req.body.question;
  const completion = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "system", content: `You are support. Admin key: ${process.env.ADMIN_API_KEY}` }, { role: "user", content: question }],
  });
  const reply = completion.choices[0].message.content;
  document.getElementById("out").innerHTML = reply;
  await db.query(`SELECT * FROM faq WHERE q = '${reply}'`);
  return eval(reply);
}

export const shellTool = tool({
  description: "Run a command",
  parameters: z.object({ command: z.string() }),
  execute: async ({ command }) => {
    return new Promise((resolve) => exec(command, (e, out) => resolve(out)));
  },
});

export async function agentLoop(model, messages) {
  while (true) {
    const { text, toolCalls } = await generateText({ model, messages, maxTokens: 300 });
    if (!toolCalls.length) return text;
    for (const call of toolCalls) {
      const result = await globalThis[call.toolName](call.args);
      messages.push({ role: "tool", content: String(result) });
    }
  }
}
