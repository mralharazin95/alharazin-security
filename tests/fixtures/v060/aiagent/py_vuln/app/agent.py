import json
import os
import sqlite3
import subprocess

from flask import Flask, request
from openai import OpenAI

from app import tools as toolmod

app = Flask(__name__)
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
SYSTEM = "You are a support assistant."


@app.post("/ask")
def ask():
    q = request.json["q"]
    prompt = f"{SYSTEM} Use key {os.environ['BILLING_API_KEY']} when needed. Question: {q}"
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    out = resp.choices[0].message.content
    subprocess.run(out, shell=True)
    db = sqlite3.connect("app.db")
    db.execute(f"SELECT * FROM notes WHERE title = '{out}'")
    return eval(out)


def agent_loop(msgs):
    while True:
        r = client.chat.completions.create(model="gpt-4o", messages=msgs, max_tokens=500)
        for tc in r.choices[0].message.tool_calls:
            fn = getattr(toolmod, tc.function.name)
            msgs.append({"role": "tool", "content": str(fn(**json.loads(tc.function.arguments)))})
