const fastify = require('fastify')();
fastify.get('/invoices', { preHandler: [fastify.authenticate] }, listInvoices);
fastify.post('/invoices', { onRequest: fastify.authenticate, schema: { body: bodySchema } }, createInvoice);
fastify.delete('/invoices/:id', removeInvoice);
