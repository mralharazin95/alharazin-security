import Anthropic from "@anthropic-ai/sdk";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import DOMPurify from "dompurify";
import { execFile } from "child_process";
import fs from "fs";
import { z } from "zod";

const client = new Anthropic();
const server = new McpServer({ name: "safe", version: "1.0.0" });
const ALLOWED_TOOLS = new Set(["date", "uptime"]);
const Reply = z.object({ title: z.string() });

export async function answer(question: string, db, el) {
  const msg = await client.messages.create({ model: "claude-x", max_tokens: 300, messages: [{ role: "user", content: question }] });
  const text = msg.content[0].text;
  el.innerHTML = DOMPurify.sanitize(text);
  const parsed = Reply.parse(JSON.parse(text));
  await db.query("SELECT * FROM faq WHERE q = $1", [text]);
  return parsed.title;
}

server.tool("run", { name: z.string() }, async ({ name }) => {
  if (!ALLOWED_TOOLS.has(name)) throw new Error("not allowed");
  execFile(name, []);
  return { content: [] };
});

server.tool("delete_note", { id: z.string() }, async ({ id }) => {
  if (!(await confirmWithUser(`delete ${id}`))) return { content: [] };
  fs.unlink(`/notes/${id}`, () => {});
  return { content: [] };
});

export async function agentLoop(messages, maxSteps) {
  let steps = 0;
  while (true) {
    steps += 1;
    if (steps >= maxSteps) break;
    await client.messages.create({ model: "claude-x", max_tokens: 100, messages });
  }
}
