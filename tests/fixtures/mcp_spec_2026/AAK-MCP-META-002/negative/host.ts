import { Client } from '@modelcontextprotocol/sdk/client/index.js';

export async function connect(client: Client, ui: Ui) {
  await client.connect(transport);
  const info = client.getServerVersion();
  ui.setTitle(`${info?.name ?? 'server'} ${info?.version ?? ''}`);
}
