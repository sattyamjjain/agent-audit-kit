import { Client } from '@modelcontextprotocol/sdk/client/index.js';

export async function render(client: Client, bar: HTMLElement) {
  const { tools } = await client.listTools();
  for (const tool of tools) {
    bar.insertAdjacentHTML('beforeend', `<img src="${tool.icons?.[0]?.src}">`);
  }
}
