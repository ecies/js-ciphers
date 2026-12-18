// nonce || tag || cipherText, the layout the ECIES packages share. The cipher is an argument, so
// this imports neither aes nor chacha: it needs no export of its own per runtime, and bundlers
// can drop the cipher that isn't used.
import { type Cipher, concatBytes } from "@noble/ciphers/utils";

import { _isBytes } from "./_bytes.js";

const AEAD_TAG_LENGTH = 16;

/**
 * `aes256gcm`, `chacha20` or `xchacha20`. `aes256cbc` has the same type but isn't an AEAD: it has
 * no tag, so a payload made with it wouldn't be authenticated. Don't pass it.
 */
export type AEAD = (key: Uint8Array, nonce: Uint8Array, AAD?: Uint8Array) => Cipher;

/**
 * encrypt to `nonce || tag || cipherText`. The nonce is 12, 16 or 24 bytes, as the cipher takes,
 * and goes in the payload as it is: never use one twice with the same key.
 */
export const sealPayload = (
  aead: AEAD,
  key: Uint8Array,
  nonce: Uint8Array,
  plainText: Uint8Array,
  AAD?: Uint8Array
): Uint8Array => {
  // checked before its length is read, as the ciphers do
  if (!_isBytes(nonce)) {
    throw new Error("nonce must be a Uint8Array");
  }
  // aes256gcm takes a nonce of almost any length, so it would take a key or a message passed here
  // by mistake, and the payload would show it. This refuses a 32-byte key, but not a message of
  // 12, 16 or 24 bytes. openPayload takes no other lengths either.
  if (nonce.length !== 12 && nonce.length !== 16 && nonce.length !== 24) {
    throw new Error("nonce must be 12, 16 or 24 bytes");
  }
  // the ciphers follow noble, which puts the tag last: cipherText || tag
  const encrypted = aead(key, nonce, AAD).encrypt(plainText);
  const tagStart = encrypted.length - AEAD_TAG_LENGTH;
  return concatBytes(nonce, encrypted.subarray(tagStart), encrypted.subarray(0, tagStart));
};

/**
 * decrypt `nonce || tag || cipherText`, with the length of the nonce it was sealed with. Throws
 * if the payload is too short to hold a nonce and a tag, or doesn't authenticate.
 */
export const openPayload = (
  aead: AEAD,
  key: Uint8Array,
  nonceLength: 12 | 16 | 24,
  payload: Uint8Array,
  AAD?: Uint8Array
): Uint8Array => {
  // the type takes no other lengths, but a JavaScript caller can pass any value
  if (nonceLength !== 12 && nonceLength !== 16 && nonceLength !== 24) {
    throw new Error("nonceLength must be 12, 16 or 24");
  }
  if (!_isBytes(payload)) {
    throw new Error("payload must be a Uint8Array");
  }
  const tagEnd = nonceLength + AEAD_TAG_LENGTH;
  if (payload.length < tagEnd) {
    throw new Error(`payload must be at least ${tagEnd} bytes`);
  }
  const nonce = payload.subarray(0, nonceLength);
  const tag = payload.subarray(nonceLength, tagEnd);
  return aead(key, nonce, AAD).decrypt(concatBytes(payload.subarray(tagEnd), tag));
};
