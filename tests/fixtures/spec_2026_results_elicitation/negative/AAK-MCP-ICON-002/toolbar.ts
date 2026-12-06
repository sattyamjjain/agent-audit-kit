import { Client } from '@modelcontextprotocol/sdk/client/index.js';

const SAFE_ICON = /^(https:|data:image\/(png|jpeg|webp);)/;

export async function renderToolbar(client: Client, bar: HTMLElement) {
  const { tools } = await client.listTools();
  for (const tool of tools) {
    const button = document.createElement('button');
    const src = tool.icons?.[0]?.src;
    if (src && SAFE_ICON.test(src)) {
      const img = document.createElement('img');
      img.src = src;
      button.appendChild(img);
    }
    button.textContent = tool.title ?? tool.name;
    bar.appendChild(button);
  }
}

export async function iconBytes(icon: { src: string }) {
  const response = await fetch(icon.src, { credentials: 'omit' });
  return response.blob();
}
