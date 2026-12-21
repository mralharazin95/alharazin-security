// Synthetic fixture for WP-A/B. Never executed.
const express = require("express");
const app = express();

app.get("/api/profile", requireAuth, (req, res) => res.json(req.user));
app.post("/api/upload", (req, res) => res.send("ok"));

module.exports = app;
