async function load(link: { uri: string }) {
  return fetch(link.uri).then((r) => r.text());
}

// The link is passed to a function defined before the check.
export async function gather(result: any, context: string[]) {
  for (const item of result.content) {
    if (item.type === 'resource_link') {
      context.push(await load(item));
    }
  }
}
