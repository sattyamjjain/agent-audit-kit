import tls from 'node:tls';

// The same list, held in a variable: only a string literal in the option is read.
const curves = 'P-256:P-384';
export const socket = tls.connect({ host: 'tools.example.com', port: 443, ecdhCurve: curves });
