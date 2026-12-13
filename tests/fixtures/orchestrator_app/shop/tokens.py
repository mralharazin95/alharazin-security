import secrets
import time

_RESET = {}


def create_reset_token(email):
    tok = secrets.token_urlsafe(32)
    _RESET[tok] = (email, time.time())
    return tok


def use_reset_token(tok):
    entry = _RESET.get(tok)
    if entry is None:
        return None
    return entry[0]
