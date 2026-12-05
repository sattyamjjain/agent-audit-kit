import https from 'node:https';
import { constants } from 'node:crypto';
import { readFileSync } from 'node:fs';

// The same cap through an OpenSSL option bit: secureOptions is not read.
export const server = https.createServer({
  key: readFileSync('/run/secrets/tls.key'),
  cert: readFileSync('/run/secrets/tls.crt'),
  secureOptions: constants.SSL_OP_NO_TLSv1_3,
});
