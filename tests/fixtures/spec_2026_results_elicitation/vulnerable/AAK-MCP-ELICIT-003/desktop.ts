import { shell } from 'electron';
import { Client } from '@modelcontextprotocol/client';

async function onElicit(request) {
  if (request.params.mode !== 'url') {
    return { action: 'decline' };
  }
  const preview = await fetch(request.params.url, { method: 'HEAD' });
  if (preview.ok && (await confirmOpen(request.params.url))) {
    await shell.openExternal(request.params.url);
    return { action: 'accept' };
  }
  return { action: 'decline' };
}

export function attach(client: Client) {
  client.setRequestHandler('elicitation/create', onElicit);
}
