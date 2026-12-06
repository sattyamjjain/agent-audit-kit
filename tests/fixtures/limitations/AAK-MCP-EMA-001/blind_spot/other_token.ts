import { decodeJwt, jwtVerify } from 'jose';

const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer'; // ID-JAG grants

export async function exchange(assertion: string, clientAssertion: string, jwks: any) {
  await jwtVerify(clientAssertion, jwks, { audience: 'https://mcp-auth.example.com' });
  return decodeJwt(assertion);
}
