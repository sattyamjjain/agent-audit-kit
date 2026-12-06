const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';

export async function requestIdJag(idpTokenEndpoint: string, idToken: string, issuer: string) {
  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    requested_token_type: ID_JAG,
    audience: issuer,
    subject_token: idToken,
    subject_token_type: 'urn:ietf:params:oauth:token-type:id_token',
  });
  const response = await fetch(idpTokenEndpoint, { method: 'POST', body });
  return (await response.json()).access_token;
}
