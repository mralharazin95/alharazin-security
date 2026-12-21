const express = require('express');
const orders = express.Router();
orders.use(requireAuth);
orders.get('/orders', listOrders);
orders.post('/orders', createOrder);
orders.delete('/orders/:id', deleteOrder);
module.exports = orders;
