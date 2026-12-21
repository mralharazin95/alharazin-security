# Synthetic fixture (WP-C/J): a model call with one tool. Not a real application; no key is present.
import subprocess
from openai import OpenAI

client = OpenAI()


def run_shell(cmd):
    return subprocess.run(["echo", cmd], capture_output=True, text=True).stdout


def answer(question):
    reply = client.chat.completions.create(model="m", max_tokens=200, messages=[{"role": "user", "content": question}],
                                           tools=[{"type": "function", "function": {"name": "run_shell"}}])
    for call in reply.choices[0].message.tool_calls or []:
        run_shell(call.function.arguments)
    return reply
