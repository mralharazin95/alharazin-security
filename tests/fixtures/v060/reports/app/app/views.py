"""Synthetic fixture (tests only)."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/orders/<order_id>")
def order(order_id):
    return {"id": order_id, "note": request.args.get("note", "")}
