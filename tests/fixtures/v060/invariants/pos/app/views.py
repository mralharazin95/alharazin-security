"""Synthetic fixture (never executed): a guarded and an unguarded admin route, a tenant-less query, a cookie flag turned off."""
from flask import Flask

app = Flask(__name__)
app.config["SESSION_COOKIE_SECURE"] = False


@app.get("/admin/users")
@admin_required
def list_users():
    return "users"


@app.post("/admin/users/delete")
def delete_user():
    return "deleted"


INVOICES_BY_ID = "SELECT total FROM invoices WHERE id = ?"
INVOICES_BY_ORG = "SELECT total FROM invoices WHERE id = ? AND org_id = ?"
