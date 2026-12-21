const Router = require('@koa/router');
const kr = new Router();
kr.get('/tickets', authenticate, async (ctx) => { ctx.body = []; });
kr.post('/tickets', authenticate, async (ctx) => { ctx.status = 201; });
kr.del('/tickets/:id', async (ctx) => { ctx.status = 204; });
