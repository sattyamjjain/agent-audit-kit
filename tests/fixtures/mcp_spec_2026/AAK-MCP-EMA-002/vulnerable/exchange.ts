const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';

export async function requestIdJag(idpTokenEndpoint: string, idToken: string) {
  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    requested_token_type: ID_JAG,
    subject_token: idToken,
    subject_token_type: 'urn:ietf:params:oauth:token-type:id_token',
  });
  const response = await fetch(idpTokenEndpoint, { method: 'POST', body });
  return (await response.json()).access_token;
}

export function appended(idToken: string) {
  const form = new URLSearchParams();
  form.append('requested_token_type', 'urn:ietf:params:oauth:token-type:id-jag');
  form.append('subject_token', idToken);
  return form;
}
