import assert from "node:assert/strict";
import {test} from "node:test";
import {
    BLOCK_INFO,
    decodeBase64Url,
    decodePayload,
    encodeBase64Url,
    encodePayload,
    escapeInlineMarkdown,
    fromMarkdown,
    INLINE_TOKEN_PREFIX,
    inlinePayloadFromToken,
    replaceInlineToken,
    stripInvisible,
    toInlineMarkdown,
    toMarkdown,
} from "./blockFormat.ts";
import {CryptoError} from "./crypto.ts";

test("base64url round-trips every length, including empty", () => {
    for (let length = 0; length < 40; length++) {
        const bytes = Uint8Array.from({length}, (_, i) => (i * 37 + 5) & 0xff);
        const text = encodeBase64Url(bytes);
        assert.ok(/^[A-Za-z0-9_-]*$/.test(text), "no padding or unsafe chars");
        assert.deepEqual(decodeBase64Url(text), bytes);
    }
});

test("base64url decoder rejects malformed text", () => {
    assert.equal(decodeBase64Url("abc="), null, "padding is not allowed");
    assert.equal(decodeBase64Url("ab+d"), null, "standard base64 chars are not allowed");
    assert.equal(decodeBase64Url("abcde"), null, "length % 4 === 1 cannot occur");
    assert.equal(decodeBase64Url("ab cd"), null, "whitespace is not allowed");
});

const iv = new Uint8Array(12).fill(9);
const ciphertext = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

test("master payload round-trips and carries no salt", () => {
    const text = encodePayload({mode: "master", salt: null, iv, ciphertext});
    assert.ok(!text.includes("\n"));
    const back = decodePayload(text);
    assert.ok(back);
    assert.equal(back.mode, "master");
    assert.equal(back.salt, null);
    assert.deepEqual([...back.iv], [...iv]);
    assert.deepEqual([...back.ciphertext], [...ciphertext]);
});

test("standalone payload round-trips with its salt", () => {
    const salt = new Uint8Array(16).fill(3);
    const back = decodePayload(encodePayload({mode: "standalone", salt, iv, ciphertext}));
    assert.ok(back);
    assert.equal(back.mode, "standalone");
    assert.deepEqual([...back.salt!], [...salt]);
    assert.deepEqual([...back.ciphertext], [...ciphertext]);
});

test("encodePayload enforces mode/salt consistency", () => {
    assert.throws(() => encodePayload({mode: "master", salt: new Uint8Array(16), iv, ciphertext}),
        (e: unknown) => e instanceof CryptoError && e.reason === "malformed");
    assert.throws(() => encodePayload({mode: "standalone", salt: null, iv, ciphertext}),
        (e: unknown) => e instanceof CryptoError && e.reason === "malformed");
    assert.throws(() => encodePayload({mode: "master", salt: null, iv: new Uint8Array(8), ciphertext}),
        (e: unknown) => e instanceof CryptoError && e.reason === "malformed");
});

test("decodePayload rejects anything that is not our format", () => {
    assert.equal(decodePayload(""), null);
    assert.equal(decodePayload("not base64!"), null);
    assert.equal(decodePayload(encodeBase64Url(new Uint8Array(20))), null, "wrong magic");
    const goodMaster = encodePayload({mode: "master", salt: null, iv, ciphertext});
    assert.equal(decodePayload(`${goodMaster}\n`)?.mode, "master", "trailing newline from kernel data-content");
    assert.equal(decodePayload(`  ${goodMaster}\r\n`)?.mode, "master", "surrounding whitespace");
    assert.equal(decodePayload(goodMaster.slice(0, 8) + "\n" + goodMaster.slice(8)), null, "inner whitespace rejected");
    const good = decodeBase64Url(encodePayload({mode: "master", salt: null, iv, ciphertext}))!;
    const wrongVersion = good.slice();
    wrongVersion[4] = 2;
    assert.equal(decodePayload(encodeBase64Url(wrongVersion)), null);
    const wrongMode = good.slice();
    wrongMode[5] = 0x00;
    assert.equal(decodePayload(encodeBase64Url(wrongMode)), null);
    const truncated = good.slice(0, good.length - 1);
    assert.equal(decodePayload(encodeBase64Url(truncated)), null, "ciphertext shorter than tag");
    const standaloneShort = good.slice();
    standaloneShort[5] = 0x73;
    assert.equal(decodePayload(encodeBase64Url(standaloneShort)), null, "standalone without room for salt");
});

test("markdown wrapper round-trips and validates shape", () => {
    const payload = encodePayload({mode: "master", salt: null, iv, ciphertext});
    const markdown = toMarkdown(payload);
    assert.equal(markdown, `;;;${BLOCK_INFO}\n${payload}\n;;;`);
    assert.equal(fromMarkdown(markdown), payload);
    assert.equal(fromMarkdown(`;;;other/record\n${payload}\n;;;`), null, "foreign block type");
    assert.equal(fromMarkdown(`;;;${BLOCK_INFO}\n\n;;;`), null, "empty payload");
    assert.equal(fromMarkdown(`;;;${BLOCK_INFO}\n${payload}`), null, "missing closing marker");
    assert.equal(fromMarkdown(`;;;${BLOCK_INFO}\n${payload}\nextra\n;;;`), null, "extra line");
    assert.equal(fromMarkdown(`;;;${BLOCK_INFO}\n${payload}\n;;;\n{: id="20260101000000-abc" updated="20260101000000-abc"}`), payload,
        "trailing IAL line from kernel kramdown");
    assert.throws(() => toMarkdown("a\nb"), (e: unknown) => e instanceof CryptoError && e.reason === "malformed");
});

test("inline token wraps payload in inline code and reads it back despite invisible chars", () => {
    const payload = encodePayload({mode: "master", salt: null, iv, ciphertext});
    const markdown = toInlineMarkdown(payload);
    assert.equal(markdown, "`" + INLINE_TOKEN_PREFIX + payload + "`");
    // 思源在行内代码文字里会插零宽字符
    const codeText = "\u200b" + INLINE_TOKEN_PREFIX + payload + "\u2060";
    assert.equal(inlinePayloadFromToken(codeText), payload);
    assert.equal(inlinePayloadFromToken("ordinary code"), null);
    assert.equal(inlinePayloadFromToken("SERENC1:"), null);
    assert.equal(stripInvisible("a\u200bb\u2060c\ufeff"), "abc");
});

test("replaceInlineToken finds the token in kramdown and restores escaped plaintext", () => {
    const payload = encodePayload({mode: "master", salt: null, iv, ciphertext});
    const markdown = `前文 \u200b\`${INLINE_TOKEN_PREFIX}${payload}\` 后文\n{: id="20260101000000-abc" updated="20260101000000"}`;
    const plaintext = "a*b_c [x](y) `z` # +";
    const out = replaceInlineToken(markdown, payload, plaintext);
    assert.ok(out, "token should be found");
    assert.ok(!out!.includes(INLINE_TOKEN_PREFIX), "token removed");
    assert.ok(out!.includes(escapeInlineMarkdown(plaintext)), "plaintext escaped");
    assert.ok(out!.includes('{: id="20260101000000-abc"'), "IAL preserved");
    assert.equal(replaceInlineToken(out!, payload, plaintext), null, "already replaced");
    assert.equal(replaceInlineToken("前文 `other` 后文", payload, plaintext), null, "unrelated inline code");
});

test("replaceInlineToken only matches the exact payload among multiple tokens", () => {
    const a = encodePayload({mode: "master", salt: null, iv, ciphertext});
    const b = encodePayload({mode: "master", salt: null, iv, ciphertext: new Uint8Array(16).fill(7)});
    const markdown = `\`${INLINE_TOKEN_PREFIX}${a}\` 与 \`${INLINE_TOKEN_PREFIX}${b}\``;
    const out = replaceInlineToken(markdown, b, "second")!;
    assert.ok(out.includes(INLINE_TOKEN_PREFIX + a), "first token untouched");
    assert.ok(!out.includes(INLINE_TOKEN_PREFIX + b), "second token replaced");
    assert.ok(out.includes("second"));
});

test("escapeInlineMarkdown escapes markdown punctuation and leaves plain words alone", () => {
    assert.equal(escapeInlineMarkdown("plain words 123"), "plain words 123");
    assert.equal(escapeInlineMarkdown("a*b_c"), "a\\*b\\_c");
    assert.equal(escapeInlineMarkdown("`x`"), "\\`x\\`");
});
