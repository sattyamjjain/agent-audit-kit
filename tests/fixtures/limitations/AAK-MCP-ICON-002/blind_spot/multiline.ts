import { Client } from '@modelcontextprotocol/sdk/client/index.js';

// A value that is not a string or template literal is read to the end of its line.
export async function render(client: Client, el: HTMLElement) {
  const { tools } = await client.listTools();
  el.innerHTML = '<span class="icon">' +
    tools[0].icons?.[0]?.src + '</span>';
}
