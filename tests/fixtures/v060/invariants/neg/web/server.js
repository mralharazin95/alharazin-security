// Synthetic fixture (never executed)
const express = require('express');
const app = express();
app.get('/admin/stats', requireAdmin, (req, res) => res.cookie('sid', 'v', { secure: true, sameSite: 'strict' }));
// eval(req.query.code) is never called: comments are not code
const note = "eval(x) inside a string is not a call";
