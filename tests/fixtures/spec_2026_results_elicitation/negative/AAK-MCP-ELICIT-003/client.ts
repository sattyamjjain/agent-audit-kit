import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import open from 'open';

const client = new Client({ name: 'cli', version: '1.0.0' }, { capabilities: { elicitation: { url: {} } } });

client.setRequestHandler(ElicitRequestSchema, async (request) => {
  if (request.params.mode === 'url') {
    const { url } = request.params;
    const host = new URL(url).host;
    if (!(await confirmOpen(`${host} asks you to open ${url}`))) {
      return { action: 'decline' };
    }
    await open(url);
    return { action: 'accept' };
  }
  return { action: 'decline' };
});
