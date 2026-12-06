const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';

export function body(base: Record<string, string>) {
  return new URLSearchParams({ ...base, requested_token_type: ID_JAG });
}
