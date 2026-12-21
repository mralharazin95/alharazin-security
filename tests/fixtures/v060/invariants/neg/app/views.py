"""Synthetic fixture (never executed): every admin route is guarded, every invoice query names the tenant, cookies are Secure."""
from flask import Flask

app = Flask(__name__)
app.config["SESSION_COOKIE_SECURE"] = True


@app.get("/admin/users")
@admin_required
def list_users():
    return "users"


@app.after_request
def headers(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=63072000"
    resp.set_cookie("pref", "1", secure=True, httponly=True, samesite="Lax")
    return resp


INVOICES = "SELECT total FROM invoices WHERE id = ? AND org_id = ?"
