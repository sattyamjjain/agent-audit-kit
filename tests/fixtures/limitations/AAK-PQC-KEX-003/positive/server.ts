import https from 'node:https';
import { readFileSync } from 'node:fs';

// TLS capped at 1.2 by the maxVersion option.
export const server = https.createServer({
  key: readFileSync('/run/secrets/tls.key'),
  cert: readFileSync('/run/secrets/tls.crt'),
  maxVersion: 'TLSv1.2',
});
