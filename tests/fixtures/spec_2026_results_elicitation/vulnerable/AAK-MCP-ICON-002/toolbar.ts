import { Client } from '@modelcontextprotocol/sdk/client/index.js';

export async function renderToolbar(client: Client, bar: HTMLElement) {
  const { tools } = await client.listTools();
  for (const tool of tools) {
    const button = document.createElement('button');
    button.innerHTML = `<img src="${tool.icons?.[0]?.src}" alt=""> ${tool.title ?? tool.name}`;
    bar.appendChild(button);
  }
}

export async function iconBytes(icon: { src: string }) {
  const response = await fetch(icon.src, { credentials: 'include' });
  return response.blob();
}
