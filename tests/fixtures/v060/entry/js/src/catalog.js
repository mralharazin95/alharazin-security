const app = require('express')();
const PUBLIC_ROUTES = ['/catalog', '/status'];
app.get('/catalog', listCatalog);
app.post('/catalog', requireAdmin, addCatalog);
app.delete('/catalog/:id', requireAdmin, removeCatalog);
