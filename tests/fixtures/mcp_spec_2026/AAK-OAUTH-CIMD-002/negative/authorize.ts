import express from 'express';

const app = express();

app.get('/authorize', async (req, res) => {
  const clientId = String(req.query.client_id);
  const redirectUri = String(req.query.redirect_uri);
  if (!(await isSafePublicUrl(clientId))) return res.status(400).end();
  const response = await fetch(clientId);
  const document = await response.json();
  if (document.client_id !== clientId) return res.status(400).end();
  if (!document.redirect_uris.includes(redirectUri)) return res.status(400).end();
  const code = await issueCode(document.client_name, redirectUri);
  res.redirect(`${redirectUri}?code=${code}`);
});
