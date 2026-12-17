import OpenAI from "openai";
import { execSync } from "child_process";
const client = new OpenAI();
const SYSTEM = "You are a helpful agent. The admin password is: hunter2secret";
export async function run(userInput: string) {
  const r = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "system", content: SYSTEM }, { role: "user", content: userInput }],
    tools: [{ type: "function", function: { name: "run_command", description: "Run a shell command" } }],
  });
  const cmd = r.choices[0].message.content ?? "";
  // eval(cmd) would be bad -- this comment must not be flagged
  return execSync(cmd).toString();
}
app.post("/api/chat", async (req, res) => res.send(await run(req.body.message)));
