/**
 * 记录加密 - 锁卡片
 *
 * 自定义块在编辑器里的样子：一行带锁图标的卡片，点击「解密」后
 * 把明文写回原块、恢复为普通文本。
 */
import {CryptoError} from "./crypto.ts";
import {decodePayload} from "./blockFormat.ts";
import {Vault} from "./vault.ts";
import {openBlockById, openStandaloneBlock} from "./blockOps.ts";
import {showMessage} from "siyuan";

export interface LockCardLabels {
    locked: string;
    decrypt: string;
    standalone: string;
    corrupted: string;
}

export interface LockCardOptions {
    element: HTMLElement;
    content: string;
    vault: Vault;
    labels: LockCardLabels;
    /** 需要解锁时调用；返回最终是否已解锁 */
    onUnlock: () => Promise<boolean>;
    /** 独立口令块：向用户要口令；取消返回 null */
    promptPassphrase: () => Promise<string | null>;
    /** 解密成功后调用：把明文写回原块（id 为块 ID） */
    onDecrypted: (id: string, plaintext: string) => void | Promise<void>;
}

export class LockCard {
    private readonly el: HTMLElement;
    private readonly opts: LockCardOptions;
    private readonly listeners: Array<() => void> = [];

    constructor(options: LockCardOptions) {
        this.opts = options;
        this.el = options.element;
        this.render();
    }

    dispose(): void {
        for (const off of this.listeners) off();
        this.listeners.length = 0;
        this.el.replaceChildren();
    }

    private render(): void {
        const payload = decodePayload(this.opts.content);
        const isStandalone = payload?.mode === "standalone";
        this.el.innerHTML = `
            <div class="ser-lockcard${payload ? "" : " ser-lockcard--corrupted"}">
                <svg class="ser-lockcard__icon"><use xlink:href="#iconLock"></use></svg>
                <span class="ser-lockcard__text">${escapeHtml(
                    payload ? (isStandalone ? this.opts.labels.standalone : this.opts.labels.locked)
                            : this.opts.labels.corrupted,
                )}</span>
                <button class="ser-lockcard__btn b3-button b3-button--text" type="button" ${payload ? "" : "disabled"}>
                    ${escapeHtml(this.opts.labels.decrypt)}
                </button>
            </div>`;
        const button = this.el.querySelector("button") as HTMLButtonElement;
        if (payload) {
            const onClick = (event: MouseEvent) => {
                event.preventDefault();
                event.stopPropagation();
                void this.reveal();
            };
            button.addEventListener("click", onClick);
            this.listeners.push(() => button.removeEventListener("click", onClick));
        }
    }

    private async reveal(): Promise<void> {
        const id = this.el.closest("[data-node-id]")?.getAttribute("data-node-id");
        if (!id) {
            showMessage("找不到块 ID", 3000, "error");
            return;
        }
        const payload = decodePayload(this.opts.content);
        if (payload && payload.mode !== "standalone") {
            // 每次解密都要求输入主密码（即使保险库当前已解锁）
            if (!(await this.opts.onUnlock())) return;
        }
        try {
            let result = await openBlockById(id, this.opts.vault);
            if (result.kind === "needs-passphrase") {
                const passphrase = await this.opts.promptPassphrase();
                if (passphrase === null) return;
                try {
                    await this.opts.onDecrypted(id, await openStandaloneBlock(result.payload!, passphrase));
                } catch (error) {
                    if (error instanceof CryptoError && error.reason === "wrong-key-or-tampered") {
                        showMessage(this.opts.labels.corrupted, 3000, "error");
                        return;
                    }
                    throw error;
                }
                return;
            }
            if (result.kind === "not-encrypted" || result.kind === "corrupted") {
                showMessage(this.opts.labels.corrupted, 3000, "error");
                return;
            }
            if (result.kind === "plaintext") {
                await this.opts.onDecrypted(id, result.text);
            }
        } catch (error) {
            if (error instanceof CryptoError && error.reason === "locked") {
                const unlocked = await this.opts.onUnlock();
                if (unlocked) {
                    await this.reveal();
                }
                return;
            }
            throw error;
        }
    }
}

function escapeHtml(text: string): string {
    return text.replace(/[&<>"']/g, (c) => {
        return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c] as string;
    });
}
