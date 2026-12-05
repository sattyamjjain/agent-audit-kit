// JWT, JOSE and Node key generation the CBOM inventory reads (fixture, never run).
import jsonwebtoken from "jsonwebtoken";
import * as jose from "jose";
import { SignJWT, jwtVerify, importSPKI } from "jose";
import { generateKeyPairSync, generateKeyPair } from "node:crypto";

export function issue(claims: object, key: string): string {
  return jsonwebtoken.sign(claims, key, { algorithm: "ES256", expiresIn: "1h" });
}

export function check(token: string, key: string): object {
  return jsonwebtoken.verify(token, key, { algorithms: ["ES256", "RS256"] }) as object;
}

export async function issueJose(claims: object, key: CryptoKey): Promise<string> {
  return new SignJWT({ ...claims }).setProtectedHeader({ alg: "EdDSA" }).sign(key);
}

export async function checkJose(token: string, key: CryptoKey) {
  return jwtVerify(token, key, { algorithms: ["EdDSA"] });
}

export const spki = (pem: string) => importSPKI(pem, "PS384");
export const fresh = () => jose.generateKeyPair("ES512");

// jsonwebtoken.sign(claims, key, { algorithm: "HS512" }) -- commented out, not read

export function nodeKeys() {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 4096 });
  const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const ed = generateKeyPairSync("ed25519");
  const pq = generateKeyPairSync("ml-dsa-44");
  const kem = generateKeyPairSync("ml-kem-768");
  generateKeyPair("slh-dsa-sha2-128s", {}, () => {});
  return { rsa, ec, ed, pq, kem };
}
