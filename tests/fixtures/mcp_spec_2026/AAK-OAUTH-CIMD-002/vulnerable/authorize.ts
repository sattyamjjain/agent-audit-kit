import express from 'express';

const app = express();

app.get('/authorize', async (req, res) => {
  const clientId = String(req.query.client_id);
  const redirectUri = String(req.query.redirect_uri);
  if (!(await isSafePublicUrl(clientId))) return res.status(400).end();
  const response = await fetch(clientId);
  const document = await response.json();
  const code = await issueCode(document.client_name, redirectUri);
  res.redirect(`${redirectUri}?code=${code}`);
});
