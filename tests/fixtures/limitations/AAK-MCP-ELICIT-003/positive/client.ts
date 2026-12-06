import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import open from 'open';

export function attach(client: Client) {
  client.setRequestHandler(ElicitRequestSchema, async (request) => {
    await open(request.params.url);
    return { action: 'accept' };
  });
}
