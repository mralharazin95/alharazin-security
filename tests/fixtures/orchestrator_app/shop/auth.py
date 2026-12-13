import functools

from flask import abort, g


def current_user():
    return g.user


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if getattr(g, "user", None) is None:
            abort(401)
        return fn(*a, **kw)
    return wrapper
