// Synthetic fixture (WP-C/J): an Express route plus a page script. Not a real application.
const express = require("express");
const app = express();
app.get("/profile", (req, res) => { res.json({ name: req.query.name }); });
app.listen(3000);
