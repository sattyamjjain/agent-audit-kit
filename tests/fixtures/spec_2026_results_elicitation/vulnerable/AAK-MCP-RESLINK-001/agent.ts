import { Client } from '@modelcontextprotocol/sdk/client/index.js';

export async function gather(client: Client, q: string, context: string[]) {
  const result = await client.callTool({ name: 'search', arguments: { q } });
  for (const item of result.content) {
    if (item.type === 'resource_link') {
      const body = await fetch(item.uri).then((r) => r.text());
      context.push(body);
    }
  }
}
