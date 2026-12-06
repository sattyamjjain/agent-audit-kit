import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import open from 'open';

async function launch(target: string) {
  await open(target);
}

// The handler passes the URL to a function of its own that opens it.
export function attach(client: Client) {
  client.setRequestHandler(ElicitRequestSchema, async (request) => {
    await launch(request.params.url);
    return { action: 'accept' };
  });
}
