import express from 'express';
import httpProxy from 'http-proxy';

const app = express();
const proxy = httpProxy.createProxyServer();
const upstreams: Record<string, string> = { acme: 'http://acme-mcp.internal' };

app.post('/mcp', (req, res) => {
  if (req.headers['mcp-param-role'] !== 'admin') {
    return res.status(403).end();
  }
  const tenant = req.get('Mcp-Param-Tenant');
  proxy.web(req, res, { target: upstreams[tenant] });
});
