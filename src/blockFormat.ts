/**
 * 记录加密 - 密文容器格式
 *
 * 把加解密层产出的字节打包成一行可放进思源自定义块的 base64url 文本，
 * 以及这一行外层的 ;;;info / ;;; 包装。纯函数，无依赖。
 */
import {CryptoError, CRYPTO} from "./crypto.ts";
import type {Bytes} from "./crypto.ts";

/** 插件包名，必须与 plugin.json 的 name 一致；自定义块 info 是「包名/块类型」。 */
export const PLUGIN_NAME = "siyuan-encrypted-record";
export const BLOCK_TYPE = "record";
export const BLOCK_INFO = `${PLUGIN_NAME}/${BLOCK_TYPE}`;

/** 行内密文标记：放在 inline code 里，例如 `SERENC1:<payload>` */
export const INLINE_TOKEN_PREFIX = "SERENC1:";

export type PayloadMode = "master" | "standalone";

/** 一个已加密块的全部数据。master 模式不带盐（盐在保险库里），standalone 自带盐。 */
export interface EncryptedPayload {
    mode: PayloadMode;
    salt: Bytes | null;
    iv: Bytes;
    ciphertext: Bytes;
}

const MAGIC = [0x53, 0x59, 0x45, 0x52]; // "SYER"
const VERSION = 1;
const MODE_BYTE: Record<PayloadMode, number> = {master: 0x6d, standalone: 0x73};
const HEADER_BYTES = 6;

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** 字节 → 无填充 base64url。 */
export function encodeBase64Url(bytes: Uint8Array | Bytes): string {
    const out: string[] = [];
    for (let i = 0; i < bytes.length; i += 3) {
        const b0 = bytes[i];
        const has1 = i + 1 < bytes.length;
        const has2 = i + 2 < bytes.length;
        const b1 = has1 ? bytes[i + 1] : 0;
        const b2 = has2 ? bytes[i + 2] : 0;
        out.push(B64[b0 >> 2], B64[((b0 & 0x03) << 4) | (b1 >> 4)]);
        if (has1) {
            out.push(B64[((b1 & 0x0f) << 2) | (b2 >> 6)]);
        }
        if (has2) {
            out.push(B64[b2 & 0x3f]);
        }
    }
    return out.join("");
}

/**
 * 无填充 base64url → 字节。任何非法输入返回 null，不抛异常：
 * 这个函数也用来判断「一段文本是不是我们的密文」。
 */
export function decodeBase64Url(text: string): Bytes | null {
    if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
        return null;
    }
    const out = new Uint8Array(Math.ceil(text.length * 3 / 4));
    let offset = 0;
    for (let i = 0; i < text.length; i += 4) {
        const chunk = text.slice(i, i + 4);
        const codes: number[] = [];
        for (const char of chunk) {
            const code = B64.indexOf(char);
            if (code < 0) {
                return null;
            }
            codes.push(code);
        }
        out[offset++] = (codes[0] << 2) | (codes[1] >> 4);
        if (codes.length > 2) {
            out[offset++] = ((codes[1] & 0x0f) << 4) | (codes[2] >> 2);
        }
        if (codes.length > 3) {
            out[offset++] = ((codes[2] & 0x03) << 6) | codes[3];
        }
    }
    return out.subarray(0, offset);
}

/**
 * 把密文包编码成一行 base64url。布局：
 *   magic "SYER"(4) | version(1) | mode(1) | [salt(16), 仅 standalone] | iv(12) | ciphertext
 */
export function encodePayload(payload: EncryptedPayload): string {
    const salt = payload.salt ?? new Uint8Array(0);
    if (payload.mode === "standalone" && salt.length !== CRYPTO.saltBytes) {
        throw new CryptoError("malformed", "Standalone payload requires a 16-byte salt");
    }
    if (payload.mode === "master" && salt.length !== 0) {
        throw new CryptoError("malformed", "Master payload must not carry a salt");
    }
    if (payload.iv.length !== CRYPTO.ivBytes) {
        throw new CryptoError("malformed", `IV must be ${CRYPTO.ivBytes} bytes`);
    }
    const buffer = new Uint8Array(HEADER_BYTES + salt.length + payload.iv.length + payload.ciphertext.length);
    buffer.set(MAGIC, 0);
    buffer[4] = VERSION;
    buffer[5] = MODE_BYTE[payload.mode];
    buffer.set(salt, HEADER_BYTES);
    buffer.set(payload.iv, HEADER_BYTES + salt.length);
    buffer.set(payload.ciphertext, HEADER_BYTES + salt.length + payload.iv.length);
    return encodeBase64Url(buffer);
}

/** 解析一行密文。不是本插件格式、版本不认识、字段长度不对，一律返回 null。 */
export function decodePayload(text: string): EncryptedPayload | null {
    // 思源把自定义块内容存进 data-content 时会带尾部换行，这里容忍首尾空白
    const buffer = decodeBase64Url(text.trim());
    if (!buffer || buffer.length < HEADER_BYTES + CRYPTO.ivBytes + CRYPTO.tagBits / 8) {
        return null;
    }
    if (buffer[0] !== MAGIC[0] || buffer[1] !== MAGIC[1] || buffer[2] !== MAGIC[2] || buffer[3] !== MAGIC[3]) {
        return null;
    }
    if (buffer[4] !== VERSION) {
        return null;
    }
    const mode: PayloadMode | null =
        buffer[5] === MODE_BYTE.master ? "master" : buffer[5] === MODE_BYTE.standalone ? "standalone" : null;
    if (!mode) {
        return null;
    }
    const saltLength = mode === "standalone" ? CRYPTO.saltBytes : 0;
    const ivStart = HEADER_BYTES + saltLength;
    const ciphertextStart = ivStart + CRYPTO.ivBytes;
    if (buffer.length < ciphertextStart + CRYPTO.tagBits / 8) {
        return null;
    }
    return {
        mode,
        salt: saltLength ? buffer.slice(HEADER_BYTES, ivStart) : null,
        iv: buffer.slice(ivStart, ciphertextStart),
        ciphertext: buffer.slice(ciphertextStart),
    };
}

/** 包成可直接写入文档的 Markdown（思源自定义块语法）。 */
export function toMarkdown(payloadText: string): string {
    if (payloadText.includes("\n")) {
        throw new CryptoError("malformed", "Payload must be a single line");
    }
    return `;;;${BLOCK_INFO}\n${payloadText}\n;;;`;
}

/**
 * 从块 Markdown 取回密文行；不是本插件的块返回 null。
 * 内核返回的 kramdown 尾部可能带一行 IAL（{: id="..." ...}），要容忍。
 */
export function fromMarkdown(markdown: string): string | null {
    const lines = markdown.split("\n").filter((line) => !/^\{:\s.*\}$/.test(line.trim()));
    if (lines.length !== 3 || lines[0] !== `;;;${BLOCK_INFO}` || lines[2] !== ";;;") {
        return null;
    }
    return lines[1].length > 0 ? lines[1] : null;
}

/** 去掉思源在行内代码周围插入的零宽字符/词连接符。 */
export function stripInvisible(text: string): string {
    return text.replace(/[\u200b\u200c\u200d\u2060\ufeff]/g, "");
}

/** 把密文载荷包成 Markdown 行内代码：`SERENC1:<payload>`。 */
export function toInlineMarkdown(payloadText: string): string {
    if (payloadText.includes("`") || /[\r\n]/.test(payloadText)) {
        throw new CryptoError("malformed", "Inline payload must be a single line without backticks");
    }
    return "`" + INLINE_TOKEN_PREFIX + payloadText + "`";
}

/** 从行内代码的文字中取出密文载荷；不是本插件的行内密文返回 null。 */
export function inlinePayloadFromToken(tokenText: string): string | null {
    const clean = stripInvisible(tokenText).trim();
    if (!clean.startsWith(INLINE_TOKEN_PREFIX)) {
        return null;
    }
    const payload = clean.slice(INLINE_TOKEN_PREFIX.length);
    return payload.length > 0 ? payload : null;
}

/** 把要恢复成普通文字的明文按 CommonMark 规则转义，避免被当作格式。 */
export function escapeInlineMarkdown(text: string): string {
    return text.replace(/([\\`*_{}\[\]()#+\-.!|>~=$^:&<])/g, "\\$1");
}

/**
 * 在块 Markdown 中找到指定的行内密文 token 并换回明文。
 * 匹配时忽略思源插入的不可见字符；找不到返回 null。
 */
export function replaceInlineToken(markdown: string, payloadText: string, plaintext: string): string | null {
    const wanted = INLINE_TOKEN_PREFIX + payloadText;
    const re = /`([^`\n]+)`/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(markdown))) {
        if (stripInvisible(match[1]).trim() === wanted) {
            const replacement = escapeInlineMarkdown(plaintext);
            return markdown.slice(0, match.index) + replacement + markdown.slice(match.index + match[0].length);
        }
    }
    return null;
}
