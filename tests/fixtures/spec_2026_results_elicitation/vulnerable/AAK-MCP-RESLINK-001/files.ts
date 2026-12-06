import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export function attach(content: any[]): string[] {
  const out: string[] = [];
  for (const part of content) {
    switch (part.type) {
      case 'resource_link':
        out.push(readFileSync(fileURLToPath(part.uri), 'utf8'));
        break;
      default:
        break;
    }
  }
  return out;
}
