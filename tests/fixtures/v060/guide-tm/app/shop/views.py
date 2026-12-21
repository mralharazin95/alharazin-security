"""Synthetic fixture for WP-A/B (guidance and threat model). Never executed."""
import os
import sqlite3
import subprocess

from flask import Flask, request, session, abort
from flask_login import login_required, current_user

app = Flask(__name__)
app.secret_key = os.environ.get("SHOP_SESSION_KEY")


def db():
    return sqlite3.connect("shop.db")


@app.route("/login", methods=["POST"])
def login():
    user = request.form["user"]
    session["user"] = user
    return "ok"


@app.route("/orders/<oid>")
@login_required
def order(oid):
    row = db().execute("SELECT * FROM orders WHERE id = " + oid).fetchone()
    return str(row)


@app.route("/report")
def report():
    name = request.args.get("name", "")
    return subprocess.check_output("make-report " + name, shell=True)
