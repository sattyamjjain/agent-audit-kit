import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import open from 'open';

// A named handler whose body opens more than 2,000 characters after its name.
async function onElicit(
  // parameter notes, line 00: the request carries a URL-mode elicitation from the server
  // parameter notes, line 01: the request carries a URL-mode elicitation from the server
  // parameter notes, line 02: the request carries a URL-mode elicitation from the server
  // parameter notes, line 03: the request carries a URL-mode elicitation from the server
  // parameter notes, line 04: the request carries a URL-mode elicitation from the server
  // parameter notes, line 05: the request carries a URL-mode elicitation from the server
  // parameter notes, line 06: the request carries a URL-mode elicitation from the server
  // parameter notes, line 07: the request carries a URL-mode elicitation from the server
  // parameter notes, line 08: the request carries a URL-mode elicitation from the server
  // parameter notes, line 09: the request carries a URL-mode elicitation from the server
  // parameter notes, line 10: the request carries a URL-mode elicitation from the server
  // parameter notes, line 11: the request carries a URL-mode elicitation from the server
  // parameter notes, line 12: the request carries a URL-mode elicitation from the server
  // parameter notes, line 13: the request carries a URL-mode elicitation from the server
  // parameter notes, line 14: the request carries a URL-mode elicitation from the server
  // parameter notes, line 15: the request carries a URL-mode elicitation from the server
  // parameter notes, line 16: the request carries a URL-mode elicitation from the server
  // parameter notes, line 17: the request carries a URL-mode elicitation from the server
  // parameter notes, line 18: the request carries a URL-mode elicitation from the server
  // parameter notes, line 19: the request carries a URL-mode elicitation from the server
  // parameter notes, line 20: the request carries a URL-mode elicitation from the server
  // parameter notes, line 21: the request carries a URL-mode elicitation from the server
  // parameter notes, line 22: the request carries a URL-mode elicitation from the server
  // parameter notes, line 23: the request carries a URL-mode elicitation from the server
  // parameter notes, line 24: the request carries a URL-mode elicitation from the server

  request: any,
) {
  await open(request.params.url);
  return { action: 'accept' };
}

export function attach(client: Client) {
  client.setRequestHandler(ElicitRequestSchema, onElicit);
}
