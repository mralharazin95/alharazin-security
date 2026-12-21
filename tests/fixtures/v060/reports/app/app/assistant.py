"""Synthetic fixture (tests only): a model reply reaches a shell command. Never run."""
import subprocess

import anthropic

client = anthropic.Anthropic()


def answer(question):
    reply = client.messages.create(model="fixture-model", max_tokens=64, messages=[{"role": "user", "content": question}])
    text = reply.content[0].text
    subprocess.run(text, shell=True)
    return text
