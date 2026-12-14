"""A tiny Flask-style application: route decorator, request handling and responses, standard library only."""
import json
import re

from . import config, db


class App:
    def __init__(self):
        self.routes = []
        self.conn = db.connect()

    def route(self, pattern, methods=("GET",)):
        def register(fn):
            self.routes.append((re.compile("^" + re.sub(r"<(\w+)>", r"(?P<\1>[^/]+)", pattern) + "$"), tuple(methods), fn))
            return fn
        return register

    def handle(self, method, path, user=None, args=None):
        """Dispatch one request. `user` is the authenticated user name (None when not signed in)."""
        for rx, methods, fn in self.routes:
            m = rx.match(path)
            if m and method in methods:
                return fn(user=user, args=args or {}, **m.groupdict())
        return 404, {"error": "not found"}


app = App()


def session_cookie(session_id):
    parts = [f"{config.SESSION_COOKIE_NAME}={session_id}", "Path=/", f"SameSite={config.SESSION_COOKIE_SAMESITE}"]
    if config.SESSION_COOKIE_SECURE:
        parts.append("Secure")
    if config.SESSION_COOKIE_HTTPONLY:
        parts.append("HttpOnly")
    return "; ".join(parts)


@app.route("/notes", methods=("POST",))
def create_note(user, args):
    if user is None:
        return 401, {"error": "sign in required"}
    note_id = db.add_note(app.conn, user, args.get("title", ""), args.get("body", ""))
    return 201, {"id": note_id}


@app.route("/notes/<note_id>")
def view_note(user, args, note_id):
    if user is None:
        return 401, {"error": "sign in required"}
    note = db.get_note(app.conn, int(note_id))
    if note is None:
        return 404, {"error": "not found"}
    return 200, note


@app.route("/notes/<note_id>/delete", methods=("POST",))
def remove_note(user, args, note_id):
    if user is None:
        return 401, {"error": "sign in required"}
    note = db.get_note(app.conn, int(note_id))
    if note is None:
        return 404, {"error": "not found"}
    if note["owner"] != user:
        return 403, {"error": "forbidden"}
    db.delete_note(app.conn, note["id"])
    return 204, {}


@app.route("/search")
def search(user, args):
    if user is None:
        return 401, {"error": "sign in required"}
    return 200, {"results": db.search_notes(app.conn, user, args.get("q", ""))}


def main():
    print(json.dumps({"debug": config.DEBUG, "routes": [rx.pattern for rx, _, _ in app.routes]}))


if __name__ == "__main__":
    main()
