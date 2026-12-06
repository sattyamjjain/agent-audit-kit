import { jwtVerify, createRemoteJWKSet } from 'jose';

const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_JAG_TYPE = 'oauth-id-jag+jwt';
const jwks = createRemoteJWKSet(new URL('https://idp.example.com/jwks'));

export async function exchange(grantType: string, assertion: string) {
  if (grantType !== JWT_BEARER) throw new Error('unsupported_grant_type');
  const { payload } = await jwtVerify(assertion, jwks, {
    issuer: 'https://idp.example.com',
    audience: 'https://mcp-auth.example.com',
    typ: ID_JAG_TYPE,
  });
  return issueAccessToken(payload);
}
