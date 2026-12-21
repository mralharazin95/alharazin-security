const app = require('express')();
app.get('/reports', ensureAuthenticated, (req, res) => res.json([]));
app.post('/reports', (req, res) => {
  if (!req.user) { return res.sendStatus(401); }
  res.sendStatus(201);
});
