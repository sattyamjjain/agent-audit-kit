export async function gather(result: any, context: string[]) {
  for (const item of result.content) {
    if (item.type === 'resource_link') {
      context.push(await fetch(item.uri).then((r) => r.text()));
    }
  }
}
