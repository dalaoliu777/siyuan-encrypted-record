import assert from "node:assert/strict";
import {test} from "node:test";
import {CRYPTO, CryptoError, decrypt, deriveKey, encrypt} from "./crypto.ts";
import type {Bytes, RandomSource} from "./crypto.ts";

/** 确定性随机源：第 i 个字节是 (seed + i) & 0xff。固定密钥 + 固定 IV ⇒ 密文可复现。 */
function fixedRandom(seed: number): RandomSource {
    return {
        bytes(length: number): Bytes {
            return Uint8Array.from({length}, (_, i) => (seed + i) & 0xff);
        },
    };
}

const FAST = 1_000;
const password = "correct horse battery staple";
const salt = new Uint8Array(16).fill(7);

test("deriveKey rejects empty password and bad parameters", async () => {
    await assert.rejects(deriveKey("", salt, FAST), (e: unknown) =>
        e instanceof CryptoError && e.reason === "empty-password");
    await assert.rejects(deriveKey(password, salt, 0), (e: unknown) =>
        e instanceof CryptoError && e.reason === "malformed");
    await assert.rejects(deriveKey(password, new Uint8Array(3), FAST), (e: unknown) =>
        e instanceof CryptoError && e.reason === "malformed");
});

test("deriveKey defaults to the OWASP iteration count", () => {
    assert.equal(CRYPTO.kdfIterations, 310_000);
    assert.equal(CRYPTO.keyBits, 256);
});

test("encrypt then decrypt round-trips arbitrary Unicode text", async () => {
    const key = await deriveKey(password, salt, FAST);
    const plaintext = "你好，世界 🌍 — <b>not html</b>\n第二行 \"引号\" '单引号' \\ 反斜杠";
    const box = await encrypt(plaintext, key);
    assert.equal(await decrypt(box, key), plaintext);
});

test("encrypt is deterministic under a fixed random source", async () => {
    const key = await deriveKey(password, salt, FAST);
    const a = await encrypt("same input", key, fixedRandom(1));
    const b = await encrypt("same input", key, fixedRandom(1));
    assert.deepEqual(a.iv, b.iv);
    assert.deepEqual(a.ciphertext, b.ciphertext);
});

test("encrypt rejects empty plaintext", async () => {
    const key = await deriveKey(password, salt, FAST);
    await assert.rejects(encrypt("", key), (e: unknown) =>
        e instanceof CryptoError && e.reason === "empty-plaintext");
});

test("decrypt with a different key reports wrong-key-or-tampered", async () => {
    const key = await deriveKey(password, salt, FAST);
    const other = await deriveKey("another password", salt, FAST);
    const box = await encrypt("secret", key);
    await assert.rejects(decrypt(box, other), (e: unknown) =>
        e instanceof CryptoError && e.reason === "wrong-key-or-tampered");
});

test("decrypt detects a flipped ciphertext bit", async () => {
    const key = await deriveKey(password, salt, FAST);
    const box = await encrypt("secret", key);
    const tampered = box.ciphertext.slice();
    tampered[0] ^= 0x01;
    await assert.rejects(decrypt({...box, ciphertext: tampered}, key), (e: unknown) =>
        e instanceof CryptoError && e.reason === "wrong-key-or-tampered");
});

test("decrypt rejects malformed IV and too-short ciphertext before touching the key", async () => {
    const key = await deriveKey(password, salt, FAST);
    await assert.rejects(decrypt({iv: new Uint8Array(11), ciphertext: new Uint8Array(16)}, key),
        (e: unknown) => e instanceof CryptoError && e.reason === "malformed");
    await assert.rejects(decrypt({iv: new Uint8Array(12), ciphertext: new Uint8Array(15)}, key),
        (e: unknown) => e instanceof CryptoError && e.reason === "malformed");
});
