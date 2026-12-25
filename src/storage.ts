/**
 * 记录加密 - 思源插件存储适配
 *
 * VaultStorage seam 的思源侧 adapter：VaultRecord 存到插件私有目录
 * （/data/storage/petal/<plugin>/vault.json），通过 Plugin.loadData/saveData 读写。
 * 注意：这个目录不参与思源同步，换设备需要重新设置主密码——密钥材料本来就不该跨设备漫游。
 */
import type {Plugin} from "siyuan";
import {CryptoError} from "./crypto.ts";
import type {VaultRecord} from "./vault.ts";
import {decodeBase64Url, encodeBase64Url} from "./blockFormat.ts";

const STORAGE_NAME = "vault.json";

export class SiyuanVaultStorage {
    readonly #plugin: Plugin;

    constructor(plugin: Plugin) {
        this.#plugin = plugin;
    }

    async load(): Promise<VaultRecord | null> {
        // 先清缓存，避免读到其他窗口删除文件前的旧值
        delete this.#plugin.data[STORAGE_NAME];
        const raw = await this.#plugin.loadData(STORAGE_NAME);
        if (!raw || typeof raw !== "object") {
            return null;
        }
        const candidate = raw as Partial<VaultRecord>;
        if (candidate.version !== 1 ||
            typeof candidate.salt !== "string" ||
            typeof candidate.iterations !== "number" ||
            typeof candidate.wrappedDek !== "string") {
            throw new CryptoError("malformed", "vault.json has an unsupported shape");
        }
        if (!decodeBase64Url(candidate.salt) || !decodeBase64Url(candidate.wrappedDek)) {
            throw new CryptoError("malformed", "vault.json contains invalid base64url fields");
        }
        return candidate as VaultRecord;
    }

    async save(record: VaultRecord): Promise<void> {
        await this.#plugin.saveData(STORAGE_NAME, record);
    }

    /** 仅供测试与诊断：把记录编码成与落盘一致的字符串。 */
    static encodeForInspection(record: VaultRecord): string {
        return JSON.stringify({
            version: record.version,
            salt: encodeBase64Url(decodeBase64Url(record.salt)!),
            iterations: record.iterations,
            wrappedDek: encodeBase64Url(decodeBase64Url(record.wrappedDek)!),
        });
    }
}
