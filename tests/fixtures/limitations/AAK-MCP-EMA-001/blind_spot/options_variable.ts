import jwt from 'jsonwebtoken';

const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer'; // ID-JAG grants
const verifyOptions = { algorithms: ['RS256'] };

export function exchange(assertion: string, key: string) {
  return jwt.verify(assertion, key, verifyOptions);
}
