const express = require('express');
const router = express.Router();
const { requireAuth } = require('./auth');
// router.put('/items/:id', updateItem)   (commented out: must not be read as a route)
router.get('/items', requireAuth, listItems);
router.post('/items', requireAuth, createItem);
router.delete('/items/:id', deleteItem);
const note = "router.patch('/items/:id', requireAuth, patchItem)";
function listItems(req, res) { res.json([]); }
function createItem(req, res) { res.sendStatus(201); }
function deleteItem(req, res) { store.remove(req.params.id); res.sendStatus(204); }
module.exports = router;
