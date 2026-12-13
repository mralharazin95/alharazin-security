"""Tiny shop service used as an orchestrator fixture. Contains deliberately planted weaknesses (see ../PLANTED.md)."""
import sqlite3
import subprocess

import requests
from flask import Flask, abort, g, request

from shop.auth import current_user, login_required
from shop import tokens

app = Flask(__name__)


def db():
    return sqlite3.connect("shop.db")


@app.route("/items/<int:item_id>", methods=["GET"])
@login_required
def get_item(item_id):
    row = db().execute("SELECT id, owner, body FROM items WHERE id = ?", (item_id,)).fetchone()
    if row is None or row[1] != current_user().id:
        abort(404)
    return {"id": row[0], "body": row[2]}


@app.route("/items/<int:item_id>", methods=["DELETE"])
def delete_item(item_id):
    db().execute("DELETE FROM items WHERE id = ?", (item_id,))
    return {"deleted": item_id}


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    rows = db().execute(f"SELECT id, body FROM items WHERE body LIKE '%{q}%'").fetchall()
    return {"rows": rows}


@app.route("/preview")
@login_required
def preview():
    url = request.args.get("url", "")
    return requests.get(url, timeout=5).text[:2000]


@app.route("/export")
@login_required
def export():
    name = request.args.get("name", "report")
    subprocess.run(f"tar czf /tmp/{name}.tgz /srv/reports", shell=True, check=False)
    return {"ok": True}


@app.route("/password/reset", methods=["POST"])
def request_reset():
    return {"token": tokens.create_reset_token(request.form["email"])}


@app.route("/password/reset/confirm", methods=["POST"])
def confirm_reset():
    email = tokens.use_reset_token(request.form["token"])
    if not email:
        abort(403)
    return {"ok": True, "email": email}
