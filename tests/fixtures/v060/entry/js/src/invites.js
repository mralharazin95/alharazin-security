const express = require('express');
const invites = express.Router();
invites.post('/invites', requireAuth, createInvite);
invites.post('/invites/:token/accept', acceptInvite);
function createInvite(req, res) { res.sendStatus(201); }
function acceptInvite(req, res) { res.sendStatus(200); }
