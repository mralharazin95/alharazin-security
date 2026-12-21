import html
import os
import sqlite3
import subprocess

from anthropic import Anthropic
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel

client = Anthropic()
mcp = FastMCP("safe")
ALLOWED_COMMANDS = {"date", "uptime"}
MAX_STEPS = 8


class Answer(BaseModel):
    title: str


def confirm_with_user(action: str) -> bool:
    return False


@mcp.tool()
def run_command(name: str) -> str:
    if name not in ALLOWED_COMMANDS:
        raise ValueError("not allowed")
    return subprocess.run([name], capture_output=True, text=True).stdout


@mcp.tool()
def delete_file(path: str) -> str:
    if not confirm_with_user(f"delete {path}"):
        return "cancelled"
    os.remove(path)
    return "ok"


def lookup(question: str):
    r = client.messages.create(model="claude-x", max_tokens=200, messages=[{"role": "user", "content": question}])
    ans = Answer.model_validate_json(r.content[0].text)
    db = sqlite3.connect("a.db")
    rows = db.execute("SELECT * FROM notes WHERE title = ?", (ans.title,)).fetchall()
    out = r.content[0].text
    db.execute("SELECT * FROM notes WHERE title = ?", (out,))
    return rows, html.escape(out)


def loop(msgs):
    steps = 0
    while True:
        steps += 1
        if steps > MAX_STEPS:
            break
        client.messages.create(model="claude-x", max_tokens=100, messages=msgs)
