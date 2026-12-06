import express from 'express';

const app = express();
export const metadata = { client_id_metadata_document_supported: true };

app.get('/authorize', async (req, res) => {
  const clientId = String(req.query.client_id);
  if (!(await isSafePublicUrl(clientId))) {
    return res.status(400).json({ error: 'invalid_client' });
  }
  const response = await fetch(clientId, { redirect: 'error' });
  const document = await response.json();
  if (document.client_id !== clientId) {
    return res.status(400).json({ error: 'invalid_client' });
  }
  res.json({ client_name: document.client_name });
});
