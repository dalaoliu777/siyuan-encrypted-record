/**
 * 记录加密 - 保险库
 *
 * 管理主密码派生出的密钥、解锁状态和自动锁定。对外的 seam：
 *   setup / unlock / lock / changePassword / sealBlock / openBlock
 *
 * 密钥模型是「包裹」：主密码 + 盐 → KEK；KEK 包裹一把随机 DEK；DEK 加密所有块。
 * 改主密码只需用新 KEK 重新包裹同一把 DEK，不必重加密任何块。
 * 密钥只驻留内存，lock() 之后任何地方都拿不到。
 */
import {
    CRYPTO,
    CryptoError,
    decrypt,
    deriveKey,
    encrypt,
    toNonExtractable,
    unwrapKey,
    webcryptoRandom,
    wrapKey,
} from "./crypto.ts";
import {decodeBase64Url, encodeBase64Url} from "./blockFormat.ts";
import type {Bytes, RandomSource} from "./crypto.ts";
import type {EncryptedPayload} from "./blockFormat.ts";

/** 持久化到插件 storage 的记录。wrappedDek = base64url(iv ‖ 加密后的 DEK 原始字节)。 */
export interface VaultRecord {
    version: 1;
    salt: string;
    iterations: number;
    wrappedDek: string;
}

export interface VaultStorage {
    load(): Promise<VaultRecord | null>;
    save(record: VaultRecord): Promise<void>;
}

/** 定时器宿主。注入以便测试能同步触发自动锁定。 */
export interface TimerHost {
    set(callback: () => void, ms: number): unknown;
    clear(handle: unknown): void;
}

const defaultTimers: TimerHost = {
    set: (callback, ms) => globalThis.setTimeout(callback, ms),
    clear: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
};

export class Vault {
    private record: VaultRecord | null = null;
    private dek: CryptoKey | null = null;
    private timer: unknown = null;

    readonly #storage: VaultStorage;
    readonly #random: RandomSource;
    readonly #timers: TimerHost;
    readonly #iterations: number;
    #autoLockMs: number;

    constructor(options: {
        storage: VaultStorage;
        iterations?: number;
        random?: RandomSource;
        timers?: TimerHost;
        /** 无操作多久后自动锁定（毫秒）；0 表示不自动锁定 */
        autoLockMs?: number;
    }) {
        this.#storage = options.storage;
        this.#random = options.random ?? webcryptoRandom;
        this.#timers = options.timers ?? defaultTimers;
        this.#iterations = options.iterations ?? CRYPTO.kdfIterations;
        this.#autoLockMs = options.autoLockMs ?? 10 * 60_000;
    }

    /** 读取持久化记录。幂等；之后才能用 isSetup 判断是否已初始化。 */
    async init(): Promise<void> {
        if (this.record) {
            return;
        }
        this.record = await this.#storage.load();
    }

    /** 是否已经设置过主密码。 */
    get isSetup(): boolean {
        return this.record !== null;
    }

    /** 当前是否持有 DEK。 */
    get isUnlocked(): boolean {
        return this.dek !== null;
    }

    /** 首次设置主密码：生成盐和 DEK，用主密码包裹 DEK 后保存，并解锁。 */
    async setup(password: string): Promise<void> {
        if (this.record) {
            throw new CryptoError("malformed", "Vault is already set up; use changePassword");
        }
        if (password.length === 0) {
            throw new CryptoError("empty-password", "Password must not be empty");
        }
        const salt = this.#random.bytes(CRYPTO.saltBytes);
        const dek = await this.#generateDek();
        const kek = await deriveKey(password, salt, this.#iterations);
        const wrapped = await wrapKey(dek, kek, this.#random);
        this.dek = await toNonExtractable(dek);
        this.record = {
            version: 1,
            salt: encodeBase64Url(salt),
            iterations: this.#iterations,
            wrappedDek: encodeBase64Url(concat(wrapped.iv, wrapped.ciphertext)),
        };
        await this.#storage.save(this.record);
        this.#touch();
    }

    /** 用主密码解出 DEK。密码错误返回 false，不改变锁定状态。 */
    async unlock(password: string): Promise<boolean> {
        const record = this.#requireRecord();
        const salt = decodeBase64Url(record.salt);
        const wrapped = decodeBase64Url(record.wrappedDek);
        if (!salt || !wrapped || wrapped.length < CRYPTO.ivBytes + CRYPTO.tagBits / 8) {
            throw new CryptoError("malformed", "Vault record is corrupted");
        }
        let dek: CryptoKey;
        try {
            const kek = await deriveKey(password, salt, record.iterations);
            dek = await unwrapKey(
                {iv: wrapped.slice(0, CRYPTO.ivBytes), ciphertext: wrapped.slice(CRYPTO.ivBytes)},
                kek,
            );
        } catch (error) {
            if (error instanceof CryptoError && error.reason === "wrong-key-or-tampered") {
                return false;
            }
            throw error;
        }
        this.dek = await toNonExtractable(dek);
        this.#touch();
        return true;
    }

    /** 校验主密码是否正确，不改变锁定状态、不保留密钥。 */
    async verifyPassword(password: string): Promise<boolean> {
        const record = this.#requireRecord();
        const salt = decodeBase64Url(record.salt);
        const wrapped = decodeBase64Url(record.wrappedDek);
        if (!salt || !wrapped || wrapped.length < CRYPTO.ivBytes + CRYPTO.tagBits / 8) {
            throw new CryptoError("malformed", "Vault record is corrupted");
        }
        try {
            const kek = await deriveKey(password, salt, record.iterations);
            await unwrapKey(
                {iv: wrapped.slice(0, CRYPTO.ivBytes), ciphertext: wrapped.slice(CRYPTO.ivBytes)},
                kek,
            );
            return true;
        } catch (error) {
            if (error instanceof CryptoError && error.reason === "wrong-key-or-tampered") {
                return false;
            }
            throw error;
        }
    }

    /** 立即丢弃 DEK 并取消自动锁定计时。幂等。 */
    lock(): void {
        this.dek = null;
        this.#timers.clear(this.timer);
        this.timer = null;
    }

    /** 有用户活动时调用：重新计时自动锁定。未解锁或不自动锁定时无操作。 */
    touch(): void {
        if (this.dek) {
            this.#touch();
        }
    }

    /** 修改自动锁定时长（毫秒，0 表示不自动锁定）。已解锁时立即按新时长重新计时。 */
    configureAutoLock(autoLockMs: number): void {
        this.#autoLockMs = Math.max(0, Math.floor(autoLockMs));
        if (this.dek) {
            this.#touch();
        } else {
            this.#timers.clear(this.timer);
            this.timer = null;
        }
    }

    /**
     * 改主密码。只要当前密码正确即可（锁定状态下也能改，不会顺带解锁）。
     * 只重包 DEK，DEK 不变，所以所有已加密块保持可解。
     */
    async changePassword(currentPassword: string, newPassword: string): Promise<void> {
        const record = this.#requireRecord();
        if (newPassword.length === 0) {
            throw new CryptoError("empty-password", "Password must not be empty");
        }
        const oldSalt = decodeBase64Url(record.salt);
        const oldWrapped = decodeBase64Url(record.wrappedDek);
        if (!oldSalt || !oldWrapped) {
            throw new CryptoError("malformed", "Vault record is corrupted");
        }
        let extractableDek: CryptoKey;
        try {
            const oldKek = await deriveKey(currentPassword, oldSalt, record.iterations);
            extractableDek = await unwrapKey(
                {iv: oldWrapped.slice(0, CRYPTO.ivBytes), ciphertext: oldWrapped.slice(CRYPTO.ivBytes)},
                oldKek,
            );
        } catch (error) {
            if (error instanceof CryptoError && error.reason === "wrong-key-or-tampered") {
                throw new CryptoError("wrong-key-or-tampered", "Current password is incorrect");
            }
            throw error;
        }
        const newSalt = this.#random.bytes(CRYPTO.saltBytes);
        const newKek = await deriveKey(newPassword, newSalt, this.#iterations);
        const wrapped = await wrapKey(extractableDek, newKek, this.#random);
        this.record = {
            version: 1,
            salt: encodeBase64Url(newSalt),
            iterations: this.#iterations,
            wrappedDek: encodeBase64Url(concat(wrapped.iv, wrapped.ciphertext)),
        };
        await this.#storage.save(this.record);
        // 已解锁则重新计时自动锁定；锁定状态保持锁定
        this.touch();
    }

    /** 用 DEK 加密一个块（master 模式）。 */
    async sealBlock(plaintext: string): Promise<EncryptedPayload> {
        const {iv, ciphertext} = await encrypt(plaintext, this.#requireDek(), this.#random);
    return {mode: "master", salt: null, iv, ciphertext};
}

    /** 用 DEK 解密一个 master 模式的块。 */
    async openBlock(payload: EncryptedPayload): Promise<string> {
        if (payload.mode !== "master") {
            throw new CryptoError("malformed", "openBlock expects a master-mode payload");
        }
        return decrypt(payload, this.#requireDek());
    }

    #requireRecord(): VaultRecord {
        if (!this.record) {
            throw new CryptoError("malformed", "Vault is not set up");
        }
        return this.record;
    }

    #requireDek(): CryptoKey {
        if (!this.dek) {
            throw new CryptoError("locked", "Vault is locked");
        }
        return this.dek;
    }

    async #generateDek(): Promise<CryptoKey> {
        return crypto.subtle.importKey("raw", this.#random.bytes(CRYPTO.keyBits / 8), "AES-GCM", true, [
            "encrypt",
            "decrypt",
        ]);
    }

    #touch(): void {
        this.#timers.clear(this.timer);
        this.timer = null;
        if (this.#autoLockMs <= 0) {
            return;
        }
        this.timer = this.#timers.set(() => this.lock(), this.#autoLockMs);
    }
}

/**
 * 独立口令模式：不依赖保险库，用口令 + 块内随机盐派生密钥。
 * 用于「这一个块单独设口令、分享时不必给主密码」的场景。
 */
export async function sealStandalone(
    plaintext: string,
    passphrase: string,
    random: RandomSource = webcryptoRandom,
    iterations: number = CRYPTO.kdfIterations,
): Promise<EncryptedPayload> {
    const salt = random.bytes(CRYPTO.saltBytes);
    const key = await deriveKey(passphrase, salt, iterations);
    const {iv, ciphertext} = await encrypt(plaintext, key, random);
    return {mode: "standalone", salt, iv, ciphertext};
}

export async function openStandalone(
    payload: EncryptedPayload,
    passphrase: string,
    iterations: number = CRYPTO.kdfIterations,
): Promise<string> {
    if (payload.mode !== "standalone" || !payload.salt) {
        throw new CryptoError("malformed", "openStandalone expects a standalone payload");
    }
    return decrypt(payload, await deriveKey(passphrase, payload.salt, iterations));
}

function concat(head: Bytes, tail: Bytes): Bytes {
    const out = new Uint8Array(head.length + tail.length);
    out.set(head, 0);
    out.set(tail, head.length);
    return out;
}
