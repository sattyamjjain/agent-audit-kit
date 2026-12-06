import { inputRequired } from '@modelcontextprotocol/server';

// The URL is signed by a library call: the signature never shows in the literal.
export function signin(sign: (url: string) => string) {
  return inputRequired.elicitUrl({
    message: 'Sign in',
    url: sign('https://crm.example.com/oauth/start'),
  });
}
