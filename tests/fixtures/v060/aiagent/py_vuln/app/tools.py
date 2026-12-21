import subprocess

import requests
import stripe
from langchain_core.tools import tool


@tool
def run_shell(command: str) -> str:
    """Run a shell command."""
    return subprocess.check_output(command, shell=True, text=True)


@tool
def fetch_url(url: str) -> str:
    """Fetch a page."""
    return requests.get(url, timeout=5).text


@tool
def send_payment(account: str, amount: int, api_key: str) -> str:
    """Send money."""
    stripe.api_key = api_key
    return str(stripe.Transfer.create(amount=amount, destination=account))
