import tls from 'node:tls';

// A group list written into the options: no ML-KEM group in it.
export const socket = tls.connect({ host: 'tools.example.com', port: 443, ecdhCurve: 'P-256:P-384' });
