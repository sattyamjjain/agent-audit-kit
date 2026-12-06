import express from 'express';

const app = express();

app.post('/mcp', (req, res, next) => {
  const tenant = req.get('Mcp-Param-Tenant');
  if (tenant !== undefined && tenant !== req.body.params.arguments.tenant) {
    return res.status(400).json({ error: { code: -32020, message: 'HeaderMismatch' } });
  }
  next();
});
