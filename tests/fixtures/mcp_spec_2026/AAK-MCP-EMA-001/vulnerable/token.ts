import jwt from 'jsonwebtoken';

const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_JAG_TYPE = 'oauth-id-jag+jwt';

export function exchange(grantType: string, assertion: string, idpKey: string) {
  if (grantType !== JWT_BEARER) throw new Error('unsupported_grant_type');
  const claims = jwt.verify(assertion, idpKey, { algorithms: ['RS256'], issuer: 'https://idp.example.com' });
  return issueAccessToken(claims);
}
