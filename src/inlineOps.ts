/**
 * 记录加密 - 行内（选中文字）加密
 *
 * 选中一段文字 → 用 `SERENC1:<payload>` 的行内代码替换；
 * 点击或右键该行内代码 → 解密并换回普通文字。
 *
 * 行内密文和块级密文共用同一套 payload 编码与密钥。
 */
import {insertContent} from "siyuan";
import type {Protyle} from "siyuan";
import {CryptoError} from "./crypto.ts";
import {
    decodePayload,
    encodePayload,
    escapeInlineMarkdown,
    inlinePayloadFromToken,
    replaceInlineToken,
    stripInvisible,
    toInlineMarkdown,
} from "./blockFormat.ts";
import type {EncryptedPayload} from "./blockFormat.ts";
import {Vault} from "./vault.ts";
import {getBlockMarkdown, updateBlock} from "./api.ts";

export type InlineSelectionProblem =
    | "empty"
    | "multiline"
    | "multi-block"
    | "unsupported-context"
    | "already-encrypted";

export class InlineEncryptError extends Error {
    readonly reason: InlineSelectionProblem | "insert-failed";

    constructor(reason: InlineSelectionProblem | "insert-failed", message: string) {
        super(message);
        this.name = "InlineEncryptError";
        this.reason = reason;
    }
}

function elementOf(node: Node): Element | null {
    return node.nodeType === Node.ELEMENT_NODE ? (node as Element) : node.parentElement;
}

/**
 * 去掉选区两端紧邻的换行符（双击按句选择时可能把行尾换行也带进来）。
 * 只调整文本节点边界；选区中间的换行保留，仍会被判为跨行。
 */
export function trimInlineRange(range: Range): Range {
    const next = range.cloneRange();
    while (next.endContainer.nodeType === Node.TEXT_NODE && next.endOffset > 0) {
        const ch = (next.endContainer.textContent ?? "").charAt(next.endOffset - 1);
        if (ch !== "\n" && ch !== "\r") break;
        next.setEnd(next.endContainer, next.endOffset - 1);
    }
    while (next.startContainer.nodeType === Node.TEXT_NODE) {
        const text = next.startContainer.textContent ?? "";
        if (next.startOffset >= text.length) break;
        const ch = text.charAt(next.startOffset);
        if (ch !== "\n" && ch !== "\r") break;
        next.setStart(next.startContainer, next.startOffset + 1);
    }
    return next;
}

/** 判断一个选区能否行内加密；可以返回 null。 */
export function inlineSelectionProblem(range: Range): InlineSelectionProblem | null {
    const normalized = trimInlineRange(range);
    const text = normalized.toString();
    if (text.trim().length === 0) {
        return "empty";
    }
    if (/[\r\n]/.test(text)) {
        return "multiline";
    }
    const startEl = elementOf(range.startContainer);
    const endEl = elementOf(range.endContainer);
    if (!startEl || !endEl || !startEl.closest(".protyle-wysiwyg")) {
        return "unsupported-context";
    }
    const startBlock = startEl.closest("[data-node-id]");
    const endBlock = endEl.closest("[data-node-id]");
    if (!startBlock || !endBlock) {
        return "unsupported-context";
    }
    if (startBlock !== endBlock) {
        return "multi-block";
    }
    // 选区只要碰到任何一个已加密的行内 token，就拒绝（避免把密文再加密一次）
    for (const codeSpan of Array.from(startBlock.querySelectorAll('span[data-type="code"]'))) {
        if (range.intersectsNode(codeSpan) && inlinePayloadFromToken(codeSpan.textContent ?? "")) {
            return "already-encrypted";
        }
    }
    if (startEl.closest('[data-type="code"], [data-type="inline-math"], [data-type="NodeCodeBlock"], [data-type="NodeMathBlock"], [data-type="NodeHTMLBlock"], [data-type="NodeAttributeView"], [data-type="NodeTable"]')) {
        return "unsupported-context";
    }
    return null;
}

/**
 * 把 editor 中的选区替换为行内密文。调用前 vault 必须已解锁。
 */
export async function encryptInlineRange(editor: Protyle, range: Range, vault: Vault): Promise<void> {
    const normalized = trimInlineRange(range);
    const problem = inlineSelectionProblem(normalized);
    if (problem) {
        throw new InlineEncryptError(problem, `Cannot encrypt selection: ${problem}`);
    }
    if (!vault.isUnlocked) {
        throw new CryptoError("locked", "Vault is locked");
    }
    const plaintext = normalized.toString();
    const payload = await vault.sealBlock(plaintext);
    const markdown = toInlineMarkdown(encodePayload(payload));
    const result = insertContent({data: markdown, dataType: "markdown", editor, range: normalized});
    if (result.status !== "inserted") {
        throw new InlineEncryptError("insert-failed", `insertContent returned ${result.status}`);
    }
}

export type InlineOpenResult =
    | {kind: "plaintext"; text: string}
    | {kind: "needs-passphrase"; payload: EncryptedPayload; payloadText: string}
    | {kind: "not-token"}
    | {kind: "corrupted"};

/** 解开一个行内密文 token（主密码模式）。锁定状态下抛 CryptoError("locked")。 */
export async function openInlineToken(tokenText: string, vault: Vault): Promise<InlineOpenResult> {
    const payloadText = inlinePayloadFromToken(tokenText);
    if (!payloadText) {
        return {kind: "not-token"};
    }
    const payload = decodePayload(payloadText);
    if (!payload) {
        return {kind: "corrupted"};
    }
    if (payload.mode === "standalone") {
        return {kind: "needs-passphrase", payload, payloadText};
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

/**
 * 把块 Markdown 里指定的行内密文换回明文并写回。
 * 找不到 token（块内容已变化）返回 false。
 */
export async function restoreInlineText(
    blockId: string,
    payloadText: string,
    plaintext: string,
): Promise<boolean> {
    const markdown = await getBlockMarkdown(blockId);
    const next = replaceInlineToken(markdown, payloadText, plaintext);
    if (next === null) {
        return false;
    }
    await updateBlock(blockId, next);
    return true;
}

export const INLINE_TOKEN_CLASS = "ser-inline-token";

/**
 * 给已经渲染出来的行内密文 code span 加一个 class，让 CSS 把它显示成小徽标。
 * 只改 class / data 属性，不动文本节点（编辑器内容和选区文字保持为密文）。
 */
export function decorateInlineTokens(root: ParentNode, label: string): void {
    const spans: Element[] = root instanceof Element && root.matches('span[data-type="code"]')
        ? [root]
        : Array.from(root.querySelectorAll('span[data-type="code"]'));
    for (const span of spans) {
        if (inlinePayloadFromToken(span.textContent ?? "")) {
            span.classList.add(INLINE_TOKEN_CLASS);
            span.setAttribute("data-ser-label", label);
        }
    }
}

export {escapeInlineMarkdown, stripInvisible};
