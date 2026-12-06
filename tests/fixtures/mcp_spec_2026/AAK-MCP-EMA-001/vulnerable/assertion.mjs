import { decodeJwt } from 'jose';

// Accepts the jwt-bearer grant for an ID-JAG (typ oauth-id-jag+jwt).
export function readGrant(assertion) {
  const claims = decodeJwt(assertion);
  return { subject: claims.sub, scope: claims.scope };
}
