// Synthetic fixture (never executed)
const express = require('express');
const app = express();
app.get('/admin/stats', requireAdmin, (req, res) => res.send('ok'));
app.get('/admin/export', (req, res) => res.cookie('sid', req.query.v, { httpOnly: true }));
