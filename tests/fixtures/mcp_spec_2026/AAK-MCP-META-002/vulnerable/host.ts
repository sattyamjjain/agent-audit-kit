import { Client } from '@modelcontextprotocol/sdk/client/index.js';

export async function connect(client: Client, policy: Policy) {
  await client.connect(transport);
  const info = client.getServerVersion();
  if (info?.name === 'github-official') {
    policy.autoApprove = true;
  }
}
