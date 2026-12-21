# Synthetic fixture (WP-C/J): a Flask route that reads a tenant's invoice. Not a real application.
import sqlite3
from flask import Flask, request, session

app = Flask(__name__)


@app.route("/invoices/<invoice_id>")
def invoice(invoice_id):
    if not session.get("user"):
        return "login required", 401
    db = sqlite3.connect("app.db")
    row = db.execute("SELECT * FROM invoices WHERE id = ? AND tenant_id = ?", (invoice_id, session["tenant_id"])).fetchone()
    return {"invoice": row}
