// A TypeScript A2A client that fetches a card and never verifies its signature.
import { A2AClient } from "@a2a-js/sdk/client";

export async function connect(): Promise<A2AClient> {
  return A2AClient.fromCardUrl("https://invoices.example.com/.well-known/agent-card.json");
}
