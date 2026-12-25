/**
 * 记录加密 - 块级操作
 *
 * 把「按块 ID 加密 / 解密」的流程固定在这里：
 *   encrypt: 读块 Markdown → seal → 写回自定义块
 *   decrypt: 读块 Markdown → 解析容器 → 解密 → 把明文写回原位置
 */
import {CryptoError} from "./crypto.ts";
import {decodePayload, encodePayload, fromMarkdown, toMarkdown} from "./blockFormat.ts";
import {openStandalone, Vault} from "./vault.ts";
import {getBlockMarkdown, updateBlock} from "./api.ts";

export type OpenResult =
    | {kind: "plaintext"; text: string}
    | {kind: "needs-passphrase"; payload: NonNullable<ReturnType<typeof decodePayload>>}
    | {kind: "not-encrypted"}
    | {kind: "corrupted"};

/** 加密一个块：把它的 Markdown 整体替换为密文容器。 */
export async function encryptBlockById(id: string, vault: Vault): Promise<void> {
    if (!vault.isUnlocked) {
        throw new CryptoError("locked", "Vault is locked");
    }
    const markdown = await getBlockMarkdown(id);
    if (markdown.trim().length === 0) {
        throw new CryptoError("empty-plaintext", "Block is empty");
    }
    if (fromMarkdown(markdown)) {
        throw new CryptoError("malformed", "Block is already encrypted");
    }
    const payload = await vault.sealBlock(markdown);
    await updateBlock(id, toMarkdown(encodePayload(payload)));
}

/** 解密一个块，只返回明文，不改文档。 */
export async function openBlockById(id: string, vault: Vault): Promise<OpenResult> {
    const markdown = await getBlockMarkdown(id);
    const payloadText = fromMarkdown(markdown);
    if (!payloadText) {
        return {kind: "not-encrypted"};
    }
    const payload = decodePayload(payloadText);
    if (!payload) {
        return {kind: "corrupted"};
    }
    if (payload.mode === "standalone") {
        return {kind: "needs-passphrase", payload};
    }
    if (!vault.isUnlocked) {
        throw new CryptoError("locked", "Vault is locked");
    }
    try {
        return {kind: "plaintext", text: await vault.openBlock(payload)};
    } catch (error) {
        if (error instanceof CryptoError && error.reason === "wrong-key-or-tampered") {
            return {kind: "corrupted"};
        }
        throw error;
    }
}

/** 解密一个块并把明文写回原位置，恢复为普通块（不再显示锁卡片）。 */
export async function decryptBlockById(id: string, vault: Vault): Promise<OpenResult> {
    const result = await openBlockById(id, vault);
    if (result.kind === "plaintext") {
        await updateBlock(id, result.text);
    }
    return result;
}

/** 独立口令块：用口令解开。 */
export async function openStandaloneBlock(
    payload: NonNullable<ReturnType<typeof decodePayload>>,
    passphrase: string,
): Promise<string> {
    return openStandalone(payload, passphrase);
}
