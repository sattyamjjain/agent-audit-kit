// Tools arrive as an argument: nothing here names the MCP SDK or lists tools.
export function render(tools: { icons?: { src: string }[] }[], bar: HTMLElement) {
  for (const tool of tools) {
    bar.insertAdjacentHTML('beforeend', `<img src="${tool.icons?.[0]?.src}">`);
  }
}
