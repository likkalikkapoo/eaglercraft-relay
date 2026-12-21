import { createHmac, timingSafeEqual } from "node:crypto";

function secretKey(secret) {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("RELAY_SECRET must be at least 16 characters");
  }
  return secret;
}

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function signature(payload, secret) {
  return createHmac("sha256", secretKey(secret)).update(payload).digest("base64url");
}

function makeToken(claims, secret) {
  const payload = encode(claims);
  return payload + "." + signature(payload, secret);
}

function readToken(token, secret) {
  if (typeof token !== "string" || token.length > 2048) throw new Error("invalid token");
  const parts = token.split(".");
  if (parts.length !== 2) throw new Error("invalid token");
  const [payload, supplied] = parts;
  const expected = signature(payload, secret);
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) throw new Error("invalid token signature");
  let claims;
  try { claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")); }
  catch { throw new Error("invalid token payload"); }
  if (!claims || !Number.isInteger(claims.exp) || claims.exp <= Math.floor(Date.now() / 1000)) {
    throw new Error("token expired");
  }
  return claims;
}

export function createToken(secret, target, ttlSeconds = 3600) {
  if (typeof target !== "string" || !target.length) throw new Error("target is required");
  const ttl = Number(ttlSeconds);
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 604800) throw new Error("token lifetime must be 1–604800 seconds");
  return makeToken({ typ: "minecraft", target, exp: Math.floor(Date.now() / 1000) + ttl }, secret);
}

export function verifyToken(secret, token, target) {
  const claims = readToken(token, secret);
  if (claims.typ !== "minecraft" || claims.target !== target) throw new Error("token does not authorize this target");
  return true;
}

export function createScopedToken(secret, scope, ttlSeconds = 21600) {
  if (typeof scope !== "string" || !scope.length) throw new Error("scope is required");
  const ttl = Number(ttlSeconds);
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 604800) throw new Error("token lifetime must be 1–604800 seconds");
  return makeToken({ typ: "scoped", scope, exp: Math.floor(Date.now() / 1000) + ttl }, secret);
}

export function verifyScopedToken(secret, token, scope) {
  const claims = readToken(token, secret);
  if (claims.typ !== "scoped" || claims.scope !== scope) throw new Error("token does not authorize this scope");
  return true;
}
