// Test-only injection helper loaded with NODE_OPTIONS=--require.
// It makes the SHA-256 of a Merkle node input (0x01 || left || right)
// fail unexpectedly, while every other hash keeps its normal behavior.
"use strict";

const crypto = require("node:crypto");
const originalCreateHash = crypto.createHash;

crypto.createHash = function createHashWithMerkleFailure(...args) {
  const hash = originalCreateHash(...args);
  if (args[0] !== "sha256") {
    return hash;
  }
  let merkleNodeInput = false;
  const originalUpdate = hash.update;
  const originalDigest = hash.digest;
  hash.update = function update(data, ...rest) {
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (bytes.length === 65 && bytes[0] === 1) {
      merkleNodeInput = true;
    }
    return originalUpdate.call(this, data, ...rest);
  };
  hash.digest = function digest(...rest) {
    if (merkleNodeInput) {
      throw new Error(
        "injected internal merkle hash failure sensitive-proof-canary",
      );
    }
    return originalDigest.call(this, ...rest);
  };
  return hash;
};
