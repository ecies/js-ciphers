import { Buffer } from "node:buffer";

import { concatBytes, hexToBytes } from "@noble/ciphers/utils";
import { randomBytes } from "@noble/ciphers/webcrypto";
import { describe, expect, it } from "vitest";

import * as nobleAes from "../src/aes/noble";
import * as nodeAes from "../src/aes/node";
import * as nobleChacha from "../src/chacha/noble";
import * as nodeChacha from "../src/chacha/node";
import { type AEAD, openPayload, sealPayload } from "../src/payload";
import { fromOtherRealm, hello, ResizableArrayBuffer } from "./common";

const TAG_LENGTH = 16;

type Case = {
  name: string;
  node: AEAD;
  noble: AEAD;
  nonceLength: 12 | 16 | 24;
  // a published test vector, in hex
  key: string;
  nonce: string;
  aad: string;
  plainText: string;
  cipherText: string;
  tag: string;
};

// the plaintext of the chacha20 and xchacha20 vectors
const sunscreen =
  "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e";

const cases: Case[] = [
  {
    // tcId 91 in https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aes_gcm_test.json
    name: "aes256gcm with a 12-byte nonce",
    node: nodeAes.aes256gcm,
    noble: nobleAes.aes256gcm,
    nonceLength: 12,
    key: "92ace3e348cd821092cd921aa3546374299ab46209691bc28b8752d17f123c20",
    nonce: "00112233445566778899aabb",
    aad: "00000000ffffffff",
    plainText: "00010203040506070809",
    cipherText: "e27abdd2d2a53d2f136b",
    tag: "9a4a2579529301bcfb71c78d4060f52c",
  },
  {
    // tcId 240 in the same file
    name: "aes256gcm with a 16-byte nonce",
    node: nodeAes.aes256gcm,
    noble: nobleAes.aes256gcm,
    nonceLength: 16,
    key: "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f",
    nonce: "5c2ea9b695fcf6e264b96074d6bfa572",
    aad: "",
    plainText: "00".repeat(40),
    cipherText:
      "28e1c5232f4ee8161dbe4c036309e0b3254e9212bef0a93431ce5e5604c8f6a73c18a3183018b770",
    tag: "d5808a1bd11a01129bf3c6919aff2339",
  },
  {
    // https://datatracker.ietf.org/doc/html/draft-nir-cfrg-chacha20-poly1305#section-2.8.1
    name: "chacha20",
    node: nodeChacha.chacha20,
    noble: nobleChacha.chacha20,
    nonceLength: 12,
    key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce: "070000004041424344454647",
    aad: "50515253c0c1c2c3c4c5c6c7",
    plainText: sunscreen,
    cipherText:
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
    tag: "1ae10b594f09e26a7e902ecbd0600691",
  },
  {
    // https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-01#appendix-A.3.1
    name: "xchacha20",
    node: nodeChacha.xchacha20,
    noble: nobleChacha.xchacha20,
    nonceLength: 24,
    key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce: "404142434445464748494a4b4c4d4e4f5051525354555657",
    aad: "50515253c0c1c2c3c4c5c6c7",
    plainText: sunscreen,
    cipherText:
      "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e",
    tag: "c0875924c1c7987947deafd8780acf49",
  },
];

// what node:crypto and noble throw on a tag that doesn't match; node:crypto's message depends on
// the OpenSSL that Node is built with: the official Node 24 builds, on OpenSSL 3, give the first,
// and Homebrew's node@24, on OpenSSL 4, the second
const tagMismatch = /unable to authenticate data|bad decrypt|invalid (ghash )?tag/;

// what `f` throws, or "returned"
const messageOf = (f: () => unknown): string => {
  try {
    f();
    return "returned";
  } catch (e) {
    return (e as Error).message;
  }
};

for (const path of ["node", "noble"] as const) {
  describe.each(cases)(`payload, $name on the ${path} path`, (c) => {
    const aead = c[path];
    const key = hexToBytes(c.key);
    const nonce = hexToBytes(c.nonce);
    const aad = hexToBytes(c.aad);
    const plainText = hexToBytes(c.plainText);
    const payload = hexToBytes(c.nonce + c.tag + c.cipherText);
    const { nonceLength } = c;

    it("seals a known message to nonce || tag || cipherText, and opens it", () => {
      expect(sealPayload(aead, key, nonce, plainText, aad)).toStrictEqual(payload);
      expect(openPayload(aead, key, nonceLength, payload, aad)).toStrictEqual(plainText);
    });

    it("opens what it sealed without an AAD, which is the same as an empty one", () => {
      const sealed = sealPayload(aead, key, nonce, hello);
      expect(openPayload(aead, key, nonceLength, sealed)).toStrictEqual(hello);
      expect(sealPayload(aead, key, nonce, hello, new Uint8Array(0))).toStrictEqual(sealed);
    });

    // The nonce goes in the payload as it is, and aes256gcm takes one of almost any length. So
    // a message or a key passed in its place would be sealed, and readable in the payload.
    it("refuses to seal with a nonce that isn't 12, 16 or 24 bytes", () => {
      const messages: Record<number, string> = {};
      for (let length = 0; length <= 64; length++) {
        if (![12, 16, 24].includes(length)) {
          messages[length] = messageOf(() =>
            sealPayload(aead, key, randomBytes(length), plainText, aad)
          );
        }
      }
      expect(new Set(Object.values(messages))).toStrictEqual(
        new Set(["nonce must be 12, 16 or 24 bytes"])
      );
      expect(Object.keys(messages)).toHaveLength(62);
    });

    // what a JavaScript caller, or a cast, can pass. The ciphers refuse each of them too, but
    // without this check undefined, the second Uint16Array and the DataView reach the length check
    // first: undefined throws a TypeError there, and the other two are told to fix their length.
    it("refuses to seal with a nonce that isn't a Uint8Array, before reading its length", () => {
      const notBytes = [
        undefined,
        "k".repeat(16),
        Array.from(randomBytes(16)),
        new Uint16Array(16),
        new Uint16Array(8),
        new DataView(new ArrayBuffer(16)),
      ];
      const messages = notBytes.map((n) =>
        messageOf(() => sealPayload(aead, key, n as unknown as Uint8Array, plainText, aad))
      );
      expect(messages).toStrictEqual(
        Array(notBytes.length).fill("nonce must be a Uint8Array")
      );
    });

    // the type takes only 12, 16 or 24; a JavaScript caller can pass anything, and a payload
    // sealed by hand with a longer nonce would otherwise open
    it("refuses to open with a nonce length other than 12, 16 or 24", () => {
      const long = concatBytes(randomBytes(64), payload);
      const lengths: unknown[] = [
        ...Array.from({ length: 65 }, (_, length) => length).filter(
          (length) => ![12, 16, 24].includes(length)
        ),
        "16",
        undefined,
      ];
      const messages = lengths.map((length) =>
        messageOf(() => openPayload(aead, key, length as 12, long, aad))
      );
      expect(lengths).toHaveLength(64);
      expect(messages).toStrictEqual(
        Array(lengths.length).fill("nonceLength must be 12, 16 or 24")
      );
    });

    it("refuses to open a payload that isn't a Uint8Array", () => {
      const notBytes = [
        undefined,
        "k".repeat(payload.length),
        Array.from(payload),
        new Uint16Array(payload.length),
      ];
      const messages = notBytes.map((p) =>
        messageOf(() =>
          openPayload(aead, key, nonceLength, p as unknown as Uint8Array, aad)
        )
      );
      expect(messages).toStrictEqual(
        Array(notBytes.length).fill("payload must be a Uint8Array")
      );
    });

    it("takes Buffers, and Uint8Arrays from another realm", () => {
      for (const wrap of [(bytes: Uint8Array) => Buffer.from(bytes), fromOtherRealm]) {
        const given = [wrap(key), wrap(nonce), wrap(plainText), wrap(aad)] as const;
        expect(sealPayload(aead, ...given)).toStrictEqual(payload);
        expect(
          openPayload(aead, wrap(key), nonceLength, wrap(payload), wrap(aad))
        ).toStrictEqual(plainText);
      }
    });

    // eciesjs's payload follows a public key, so it starts at any offset in its buffer
    it("opens a payload that starts and ends inside its buffer, at each alignment", () => {
      for (let offset = 0; offset < 8; offset++) {
        const around = concatBytes(randomBytes(offset), payload, randomBytes(5));
        const view = around.subarray(offset, offset + payload.length);
        expect(openPayload(aead, key, nonceLength, view, aad), `${offset}`).toStrictEqual(
          plainText
        );
      }
    });

    it("seals an empty message to the nonce and the tag alone, and opens it", () => {
      const empty = new Uint8Array(0);
      const sealed = sealPayload(aead, key, nonce, empty, aad);
      expect(sealed).toHaveLength(nonceLength + TAG_LENGTH);
      expect(openPayload(aead, key, nonceLength, sealed, aad)).toStrictEqual(empty);
    });

    it("refuses a payload too short for the nonce and the tag, at every length", () => {
      const shortest = nonceLength + TAG_LENGTH;
      const messages = Array.from({ length: shortest }, (_, length) =>
        messageOf(() =>
          openPayload(aead, key, nonceLength, payload.subarray(0, length), aad)
        )
      );
      expect(messages).toStrictEqual(
        Array(shortest).fill(`payload must be at least ${shortest} bytes`)
      );
    });

    it("refuses a payload whose buffer has shrunk below it, which reads as 0 bytes", () => {
      const buffer = new ResizableArrayBuffer(payload.length, {
        maxByteLength: payload.length,
      });
      const view = new Uint8Array(buffer, 0, payload.length);
      view.set(payload);
      expect(openPayload(aead, key, nonceLength, view, aad)).toStrictEqual(plainText);
      buffer.resize(payload.length - 1);
      expect(() => openPayload(aead, key, nonceLength, view, aad)).toThrowError(
        `payload must be at least ${nonceLength + TAG_LENGTH} bytes`
      );
    });

    it("refuses a payload with any byte changed, and another key or AAD", () => {
      const refusals: Record<string, string> = {};
      for (let i = 0; i < payload.length; i++) {
        const changed = Uint8Array.from(payload);
        changed[i] ^= 1;
        refusals[`byte ${i}`] = messageOf(() =>
          openPayload(aead, key, nonceLength, changed, aad)
        );
      }
      refusals["another key"] = messageOf(() =>
        openPayload(aead, randomBytes(32), nonceLength, payload, aad)
      );
      refusals["another AAD"] = messageOf(() =>
        openPayload(aead, key, nonceLength, payload, concatBytes(aad, new Uint8Array(1)))
      );
      const others = Object.entries(refusals).filter(([, m]) => !tagMismatch.test(m));
      expect(others).toStrictEqual([]);
      expect(Object.keys(refusals)).toHaveLength(payload.length + 2);
    });

    it("leaves its arguments as they were, and returns bytes of its own", () => {
      const given = { key, nonce, plainText, aad, payload };
      const before = structuredClone(given);
      const sealed = sealPayload(aead, key, nonce, plainText, aad);
      const opened = openPayload(aead, key, nonceLength, payload, aad);
      sealed.fill(0xff);
      opened.fill(0xff);
      expect(given).toStrictEqual(before);
    });
  });
}
