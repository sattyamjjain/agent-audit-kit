import { Client } from '@modelcontextprotocol/sdk/client/index.js';

// The icon is copied into a variable of another name first.
export async function render(client: Client, el: HTMLElement) {
  const { tools } = await client.listTools();
  const svgMarkup = await (await fetch(tools[0].icons![0].src)).text();
  el.innerHTML = svgMarkup;
}
