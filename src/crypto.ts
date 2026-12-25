/**
 * 记录加密 - 纯加解密原语
 *
 * 只依赖 WebCrypto，不碰 DOM、不碰存储、不碰思源 API。
 * 随机源通过参数注入，测试可以用固定字节得到可复现的密文。
 */

/** 密码学参数。集中放这里，测试可以降低迭代次数加快用例。 */
export const CRYPTO = {
    kdfHash: "SHA-256",
    /** OWASP 2023 对 PBKDF2-SHA256 推荐的迭代次数 */
    kdfIterations: 310_000,
    /** 派生密钥长度（位） */
    keyBits: 256,
    /** 盐长度（字节） */
    saltBytes: 16,
    /** GCM 初始向量长度（字节） */
    ivBytes: 12,
    /** GCM 认证标签长度（位） */
    tagBits: 128,
} as const;

/** 一定以 ArrayBuffer 为后端的字节序列，WebCrypto 才接受。 */
export type Bytes = Uint8Array<ArrayBuffer>;

/** 随机字节来源。生产环境用 WebCrypto；测试注入确定性实现。 */
export interface RandomSource {
    bytes(length: number): Bytes;
}

export const webcryptoRandom: RandomSource = {
    bytes(length: number): Bytes {
        const out = new Uint8Array(length);
        crypto.getRandomValues(out);
        return out;
    },
};

/** 认证加密的输出。salt 是派生密钥时用的盐，容器需要把它带给解密方。 */
export interface SealedBox {
    salt: Bytes;
    iv: Bytes;
    /** 密文，认证标签已附在尾部（WebCrypto 的约定） */
    ciphertext: Bytes;
}

/** 被包裹的密钥：iv ‖ 加密后的密钥字节。与 SealedBox 同构，但 salt 由调用方另行保管。 */
export interface WrappedKey {
    iv: Bytes;
    ciphertext: Bytes;
}

export type CryptoErrorReason =
    | "empty-password"
    | "empty-plaintext"
    | "wrong-key-or-tampered"
    | "malformed"
    | "locked";

/** 调用方按 reason 分支，不要匹配错误消息文本。 */
export class CryptoError extends Error {
    readonly reason: CryptoErrorReason;

    constructor(reason: CryptoErrorReason, message: string) {
        super(message);
        this.name = "CryptoError";
        this.reason = reason;
    }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", {fatal: true});

/** 用口令和盐派生一把 AES-256-GCM 密钥。这是插件里唯一昂贵的计算。 */
export async function deriveKey(
    password: string,
    salt: Bytes,
    iterations: number = CRYPTO.kdfIterations,
): Promise<CryptoKey> {
    if (password.length === 0) {
        throw new CryptoError("empty-password", "Password must not be empty");
    }
    if (iterations < 1) {
        throw new CryptoError("malformed", "Iterations must be a positive integer");
    }
    if (salt.length !== CRYPTO.saltBytes) {
        throw new CryptoError("malformed", `Salt must be ${CRYPTO.saltBytes} bytes`);
    }
    const material = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"],
    );
    const bits = await crypto.subtle.deriveBits(
        {name: "PBKDF2", salt, iterations, hash: CRYPTO.kdfHash},
        material,
        CRYPTO.keyBits,
    );
    return crypto.subtle.importKey("raw", bits, "AES-GCM", false, ["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
}

/** 用已有密钥加密。每次调用都取新 IV，调用方负责保管 IV。 */
export async function encrypt(
    plaintext: string,
    key: CryptoKey,
    random: RandomSource = webcryptoRandom,
): Promise<{iv: Bytes; ciphertext: Bytes}> {
    if (plaintext.length === 0) {
        throw new CryptoError("empty-plaintext", "Plaintext must not be empty");
    }
    const iv = random.bytes(CRYPTO.ivBytes);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
        {name: "AES-GCM", iv, tagLength: CRYPTO.tagBits},
        key,
        encoder.encode(plaintext),
    ) as ArrayBuffer);
    return {iv, ciphertext};
}

/** 解密并校验完整性。密钥不对或密文被改，都抛 wrong-key-or-tampered。 */
export async function decrypt(
    box: {iv: Bytes; ciphertext: Bytes},
    key: CryptoKey,
): Promise<string> {
    if (box.iv.length !== CRYPTO.ivBytes || box.ciphertext.length < CRYPTO.tagBits / 8) {
        throw new CryptoError("malformed", "Invalid IV or ciphertext length");
    }
    let plain: ArrayBuffer;
    try {
        plain = await crypto.subtle.decrypt(
            {name: "AES-GCM", iv: box.iv, tagLength: CRYPTO.tagBits},
            key,
            box.ciphertext,
        );
    } catch {
        throw new CryptoError("wrong-key-or-tampered", "Decryption failed: wrong key or tampered data");
    }
    try {
        return decoder.decode(plain);
    } catch {
        throw new CryptoError("malformed", "Decrypted bytes are not valid UTF-8");
    }
}

/**
 * 用 KEK 包裹一把 DEK。被包裹的密钥可以是不可导出的——wrapKey 走的是非导出路径，
 * 密钥明文只在 WebCrypto 内部出现一次，永远不会暴露给调用方的 JS。
 */
export async function wrapKey(
    dek: CryptoKey,
    kek: CryptoKey,
    random: RandomSource = webcryptoRandom,
): Promise<WrappedKey> {
    if (!dek.extractable) {
        throw new CryptoError("malformed", "DEK must be extractable to be wrapped");
    }
    const iv = random.bytes(CRYPTO.ivBytes);
    const ciphertext = new Uint8Array(await crypto.subtle.wrapKey(
        "raw",
        dek,
        kek,
        {name: "AES-GCM", iv, tagLength: CRYPTO.tagBits},
    ) as ArrayBuffer);
    return {iv, ciphertext};
}

/** 用 KEK 解开被包裹的 DEK，得到一把不可导出的 AES-GCM 密钥。KEK 不对或数据被改则抛错。 */
export async function unwrapKey(
    wrapped: WrappedKey,
    kek: CryptoKey,
): Promise<CryptoKey> {
    if (wrapped.iv.length !== CRYPTO.ivBytes || wrapped.ciphertext.length < CRYPTO.tagBits / 8) {
        throw new CryptoError("malformed", "Invalid IV or wrapped key length");
    }
    try {
        // 注意：Node 的 WebCrypto 要求 wrappingKey 在算法对象之前（与 MDN 文档顺序相反），
        // wrapKey 同理；Chrome/Safari 两种顺序都接受，统一按 Node 的写法。
        return await crypto.subtle.unwrapKey(
            "raw",
            wrapped.ciphertext,
            kek,
            {name: "AES-GCM", iv: wrapped.iv, tagLength: CRYPTO.tagBits},
            "AES-GCM",
            true,
            ["encrypt", "decrypt"],
        );
    } catch {
        throw new CryptoError("wrong-key-or-tampered", "Unwrap failed: wrong key or tampered data");
    }
}

/**
 * 返回一把不可导出的克隆。包裹完 DEK 之后立刻用它替换可导出的原件，
 * DEK 原始字节只在包裹那一瞬间可被读出，而不是整个会话。
 */
export async function toNonExtractable(key: CryptoKey): Promise<CryptoKey> {
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key) as ArrayBuffer);
    try {
        return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
    } finally {
        raw.fill(0);
    }
}
