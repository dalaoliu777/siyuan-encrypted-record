/**
 * 记录加密 - 插件入口
 *
 * 这一层是胶水：把 crypto / blockFormat / vault 三个纯模块接到思源上。
 * 本身不含任何加解密逻辑，所有密码学都在那三个模块里。
 */
import {getActiveEditor, Plugin, Setting, showMessage} from "siyuan";
import type {IProtyle} from "siyuan";
import {CryptoError} from "./crypto.ts";
import {BLOCK_INFO, BLOCK_TYPE, inlinePayloadFromToken} from "./blockFormat.ts";
import {Vault} from "./vault.ts";
import {SiyuanVaultStorage} from "./storage.ts";
import {promptPassword} from "./dialogs.ts";
import {LockCard} from "./lockCard.ts";
import {decryptBlockById, encryptBlockById, openStandaloneBlock} from "./blockOps.ts";
import {updateBlock} from "./api.ts";
import {
    decorateInlineTokens,
    encryptInlineRange,
    inlineSelectionProblem,
    InlineEncryptError,
    openInlineToken,
    restoreInlineText,
} from "./inlineOps.ts";
import type {InlineSelectionProblem} from "./inlineOps.ts";

const SETTINGS_FILE = "settings.json";

/** 插件的非密钥设置；密钥记录另存 vault.json。 */
interface PluginSettings {
    /** 无操作多少分钟后自动锁定；0 表示不自动锁定 */
    autoLockMinutes: number;
}

const DEFAULT_SETTINGS: PluginSettings = {autoLockMinutes: 10};

export default class EncryptedRecordPlugin extends Plugin {
    private vault: Vault | null = null;
    private settings: PluginSettings = {...DEFAULT_SETTINGS};
    private topBarIcon: HTMLElement | null = null;
    private lastTextRange: Range | null = null;
    private tokenObserver: MutationObserver | null = null;

    onload(): void {
        void this.bootstrap();
    }

    onunload(): void {
        this.tokenObserver?.disconnect();
        this.tokenObserver = null;
        document.removeEventListener("selectionchange", this.onDocumentSelectionChange);
        document.removeEventListener("click", this.onDocumentClick, true);
        this.lastTextRange = null;
        this.vault?.lock();
        this.vault = null;
    }

    /** 异步初始化：先读设置，再建保险库，最后注册入口。 */
    private async bootstrap(): Promise<void> {
        this.settings = {...DEFAULT_SETTINGS, ...(await this.loadSettings())};
        this.vault = new Vault({
            storage: new SiyuanVaultStorage(this),
            autoLockMs: this.settings.autoLockMinutes * 60_000,
        });
        await this.vault.init();

        this.addIcons(ICON_SVG);
        this.topBarIcon = this.addTopBar({
            id: "lock",
            icon: "iconSerLock",
            title: this.i18n.topBarTitle,
            callback: () => void this.onTopBarClick(),
        }) ?? null;
        if (this.topBarIcon) {
            // 点图标时不抢走编辑器的选区
            this.topBarIcon.addEventListener("mousedown", (event) => event.preventDefault());
        }
        this.addCommand({
            langKey: "lock",
            hotkey: "⌥⇧⌘L",
            callback: () => void this.toggleLock(),
        });
        this.addCommand({
            langKey: "encrypt",
            langText: this.i18n.encryptSelection,
            hotkey: "⌥⇧⌘E",
            editorCallback: () => void this.encryptTextSelection(),
        });
        this.addCommand({
            langKey: "decrypt",
            langText: this.i18n.decryptSelection,
            hotkey: "⌥⇧⌘D",
            editorCallback: () => void this.decryptSelection(),
        });
        this.eventBus.on("click-blockicon", this.onBlockIcon);
        this.eventBus.on("open-menu-content", this.onOpenMenuContent);
        document.addEventListener("selectionchange", this.onDocumentSelectionChange);
        document.addEventListener("click", this.onDocumentClick, true);
        this.customBlockRenders[BLOCK_TYPE] = {render: (options) => this.renderLockedBlock(options)};
        this.startTokenDecoration();
        this.setting = this.createSetting();
        this.refreshTopBar();
    }

    private async loadSettings(): Promise<Partial<PluginSettings>> {
        const raw = await this.loadData(SETTINGS_FILE);
        return raw && typeof raw === "object" ? (raw as Partial<PluginSettings>) : {};
    }

    /** 把行内密文显示成徽标（只加 class，DOM 文本仍是密文）。 */
    private startTokenDecoration(): void {
        decorateInlineTokens(document, this.i18n.inlineBadge);
        this.tokenObserver = new MutationObserver((mutations) => {
            for (const mutation of mutations) {
                for (const node of Array.from(mutation.addedNodes)) {
                    if (node.nodeType === Node.ELEMENT_NODE) {
                        decorateInlineTokens(node as Element, this.i18n.inlineBadge);
                    }
                }
            }
        });
        this.tokenObserver.observe(document.body, {childList: true, subtree: true});
    }

    private async saveSettings(): Promise<void> {
        await this.saveData(SETTINGS_FILE, this.settings);
    }

    private requireVault(): Vault {
        if (!this.vault) {
            throw new CryptoError("locked", "Plugin is not initialized");
        }
        return this.vault;
    }

    // ───── 锁定 / 解锁 ─────

    private async toggleLock(): Promise<void> {
        const vault = this.requireVault();
        if (vault.isUnlocked) {
            vault.lock();
            this.refreshTopBar();
            showMessage(this.i18n.locked);
            return;
        }
        if (!vault.isSetup) {
            await this.setupVault();
            return;
        }
        const password = await promptPassword({
            title: this.i18n.unlock,
            hint: this.i18n.unlockHint,
        });
        if (password === null) return;
        const ok = await vault.unlock(password);
        this.refreshTopBar();
        showMessage(ok ? this.i18n.unlocked : this.i18n.wrongPassword, 3000, ok ? "info" : "error");
    }

    private async setupVault(): Promise<void> {
        const vault = this.requireVault();
        const password = await promptPassword({
            title: this.i18n.setup,
            hint: this.i18n.setupHint,
            confirm: true,
        });
        if (password === null) return;
        await vault.setup(password);
        this.refreshTopBar();
        showMessage(this.i18n.setupDone);
    }

    /** 顶栏图标随锁定状态变化：锁定时闭锁半透明，解锁后开锁实心。 */
    private refreshTopBar(): void {
        if (!this.topBarIcon) return;
        const unlocked = this.vault?.isUnlocked ?? false;
        this.topBarIcon.classList.toggle("ser-locked", !unlocked);
        this.topBarIcon.setAttribute("aria-label", this.i18n.topBarTitle);
        this.topBarIcon.innerHTML = `<svg><use xlink:href="#${unlocked ? "iconSerUnlock" : "iconSerLock"}"></use></svg>`;
    }

    // ───── 行内加密：选中文字 ─────

    /** 顶栏图标：加密选中的文字；没有选区时只提示，不弹解锁框。 */
    private async onTopBarClick(): Promise<void> {
        const range = this.currentSelectionRange();
        if (!range) {
            showMessage(this.i18n.noTextSelection, 3000, "error");
            return;
        }
        await this.encryptTextRange(range);
    }

    private onDocumentSelectionChange = (): void => {
        const selection = window.getSelection();
        if (!selection || selection.rangeCount === 0 || selection.isCollapsed) {
            this.lastTextRange = null;
            return;
        }
        const range = selection.getRangeAt(0);
        if (!editorRootOf(range.commonAncestorContainer)) {
            this.lastTextRange = null;
            return;
        }
        this.lastTextRange = range.cloneRange();
    };

    private currentSelectionRange(): Range | null {
        const selection = window.getSelection();
        if (selection && selection.rangeCount > 0 && !selection.isCollapsed) {
            const range = selection.getRangeAt(0);
            if (editorRootOf(range.commonAncestorContainer)) return range;
        }
        const cached = this.lastTextRange;
        if (cached && !cached.collapsed && cached.startContainer.isConnected &&
            editorRootOf(cached.commonAncestorContainer)) {
            return cached.cloneRange();
        }
        return null;
    }

    /** 点中行内密文（span[data-type="code"] 且带本插件前缀）时直接解密。 */
    private onDocumentClick = (event: MouseEvent): void => {
        const codeSpan = inlineCodeSpanFromNode(event.target as Node | null);
        if (!codeSpan || !inlinePayloadFromToken(codeSpan.textContent ?? "")) {
            return;
        }
        event.preventDefault();
        event.stopPropagation();
        void this.decryptInlineElement(codeSpan);
    };

    /** 快捷键 / 命令：加密当前选中的文字。 */
    private async encryptTextSelection(): Promise<void> {
        const range = this.currentSelectionRange();
        if (!range) {
            showMessage(this.i18n.noTextSelection, 3000, "error");
            return;
        }
        await this.encryptTextRange(range);
    }

    private async encryptTextRange(range: Range): Promise<void> {
        const vault = this.requireVault();
        const problem = inlineSelectionProblem(range);
        if (problem) {
            showMessage(this.inlineProblemMessage(problem), 3500, "error");
            return;
        }
        const editor = getActiveEditor();
        if (!editor) {
            showMessage(this.i18n.inlineUnsupported, 3000, "error");
            return;
        }
        if (!vault.isUnlocked) {
            await this.ensureUnlocked();
            if (!vault.isUnlocked) return;
        }
        try {
            await encryptInlineRange(editor, range, vault);
            this.lastTextRange = null;
            showMessage(this.i18n.inlineEncrypted, 2000);
        } catch (error) {
            if (error instanceof InlineEncryptError) {
                showMessage(this.inlineProblemMessage(error.reason), 3500, "error");
                return;
            }
            console.error("[siyuan-encrypted-record] encrypt inline failed", error);
            const detail = error instanceof Error ? error.message : String(error);
            showMessage(`加密失败：${detail}`, 5000, "error");
        }
    }

    private inlineProblemMessage(reason: InlineSelectionProblem | "insert-failed"): string {
        switch (reason) {
            case "empty":
                return this.i18n.noTextSelection;
            case "already-encrypted":
                return this.i18n.alreadyEncrypted;
            case "insert-failed":
                return this.i18n.inlineInsertFailed;
            default:
                return this.i18n.inlineUnsupported;
        }
    }

    /** 右键选中文字时弹出的编辑器菜单。 */
    private onOpenMenuContent = (event: CustomEvent<{
        menu: {addItem: (item: unknown) => void; menus?: unknown[]};
        protyle: IProtyle;
        element?: HTMLElement;
        range?: Range;
    }>) => {
        if (window.siyuan?.config?.readonly) return;
        const {menu, range} = event.detail;
        // 思源自带菜单项很多，把我们的入口放到菜单最上面，避免被挤出屏幕
        const addTopItem = (item: Record<string, unknown>) => {
            menu.addItem(item);
            // event.detail.menu 是 subMenu（只有 menus 数组，没有 element），
            // addItem 追加到末尾；把刚加入的这一项移到最前
            if (Array.isArray(menu.menus) && menu.menus.length > 0) {
                menu.menus.unshift(menu.menus.pop());
            }
        };
        const codeSpan = inlineCodeSpanFromNode(event.detail.element)
            ?? inlineCodeSpanFromNode(range?.startContainer ?? null);
        if (codeSpan && inlinePayloadFromToken(codeSpan.textContent ?? "")) {
            addTopItem({
                iconHTML: ICON_UNLOCK_SVG,
                label: this.i18n.decryptSelection,
                click: () => void this.decryptInlineElement(codeSpan),
            });
            return;
        }
        if (range && !range.collapsed && inlineSelectionProblem(range) === null) {
            const captured = range.cloneRange();
            addTopItem({
                iconHTML: ICON_LOCK_SVG,
                label: this.i18n.encryptSelection,
                click: () => void this.encryptTextRange(captured),
            });
        }
    };

    /** 点中行内密文 → 解密并恢复原文。 */
    private async decryptInlineElement(codeSpan: HTMLElement): Promise<void> {
        const vault = this.requireVault();
        const blockId = codeSpan.closest("[data-node-id]")?.getAttribute("data-node-id");
        const tokenText = codeSpan.textContent ?? "";
        const payloadText = inlinePayloadFromToken(tokenText);
        if (!blockId || !payloadText) {
            showMessage(this.i18n.corrupted, 3000, "error");
            return;
        }
        // 每次解密都要求输入主密码（即使保险库当前已解锁）
        if (!(await this.askPasswordForDecrypt())) return;
        const result = await openInlineToken(tokenText, vault);
        if (result.kind === "corrupted" || result.kind === "not-token") {
            showMessage(this.i18n.corrupted, 3000, "error");
            return;
        }
        if (result.kind === "needs-passphrase") {
            const passphrase = await promptPassword({
                title: this.i18n.standalonePassphrase,
                hint: this.i18n.standaloneHint,
            });
            if (passphrase === null) return;
            try {
                const text = await openStandaloneBlock(result.payload, passphrase);
                if (!await restoreInlineText(blockId, result.payloadText, text)) {
                    showMessage(this.i18n.inlineNotFound, 3000, "error");
                    return;
                }
                showMessage(this.i18n.inlineDecrypted, 2000);
            } catch {
                showMessage(this.i18n.corrupted, 3000, "error");
            }
            return;
        }
        const restored = await restoreInlineText(blockId, payloadText, result.text);
        if (!restored) {
            showMessage(this.i18n.inlineNotFound, 3000, "error");
            return;
        }
        showMessage(this.i18n.inlineDecrypted, 2000);
    }

    /** 解密选中块：明文写回原位置，恢复普通块。 */
    private async decryptSelection(): Promise<void> {
        const vault = this.requireVault();
        const range = this.currentSelectionRange();
        const codeSpan = range ? inlineCodeSpanFromNode(range.startContainer) : null;
        if (codeSpan && inlinePayloadFromToken(codeSpan.textContent ?? "")) {
            await this.decryptInlineElement(codeSpan);
            return;
        }
        const ids = selectedBlockIds();
        if (ids.length === 0) {
            showMessage(this.i18n.noSelection, 3000, "error");
            return;
        }
        if (!(await this.askPasswordForDecrypt())) return;
        for (const id of ids) {
            await this.decryptOne(id, vault);
        }
    }

    /** 右键块图标菜单。 */
    private onBlockIcon = (event: CustomEvent<{menu: import("siyuan").Menu; blockElements: HTMLElement[]}>) => {
        if (window.siyuan?.config?.readonly) return;
        const vault = this.vault;
        if (!vault) return;
        const ids = (event.detail.blockElements ?? [])
            .map((el) => el.getAttribute("data-node-id"))
            .filter((id): id is string => Boolean(id));
        if (ids.length === 0) return;

        const anyEncrypted = event.detail.blockElements.some((el) =>
            el.getAttribute("data-type") === "NodeCustomBlock" &&
            el.getAttribute("data-info") === BLOCK_INFO);

        if (anyEncrypted) {
            event.detail.menu.addItem({
                iconHTML: ICON_UNLOCK_SVG,
                label: this.i18n.decryptBlock,
                click: () => void this.decryptIds(ids),
            });
            return;
        }
        const range = this.currentSelectionRange();
        if (range && inlineSelectionProblem(range) === null &&
            ids.includes(blockIdOfNode(range.startContainer) ?? "")) {
            const captured = range.cloneRange();
            event.detail.menu.addItem({
                iconHTML: ICON_LOCK_SVG,
                label: this.i18n.encryptSelection,
                click: () => void this.encryptTextRange(captured),
            });
        }
        event.detail.menu.addItem({
            iconHTML: ICON_LOCK_SVG,
            label: this.i18n.encryptBlock,
            click: () => void this.encryptIds(ids),
        });
    };

    private async encryptIds(ids: string[]): Promise<void> {
        const vault = this.requireVault();
        if (!vault.isUnlocked) {
            await this.ensureUnlocked();
            if (!vault.isUnlocked) return;
        }
        try {
            for (const id of ids) {
                await encryptBlockById(id, vault);
            }
            showMessage(this.i18n.encrypted.replace("${n}", String(ids.length)));
        } catch (error) {
            console.error("[siyuan-encrypted-record] encrypt block failed", error);
            const detail = error instanceof Error ? error.message : String(error);
            showMessage(`加密失败：${detail}`, 5000, "error");
        }
    }

    private async decryptIds(ids: string[]): Promise<void> {
        const vault = this.requireVault();
        if (!(await this.askPasswordForDecrypt())) return;
        try {
            for (const id of ids) {
                await this.decryptOne(id, vault);
            }
        } catch (error) {
            console.error("[siyuan-encrypted-record] decrypt block failed", error);
            const detail = error instanceof Error ? error.message : String(error);
            showMessage(`解密失败：${detail}`, 5000, "error");
        }
    }

    /** 解密一个块并把明文写回原位置（调用前已通过主密码校验）。 */
    private async decryptOne(id: string, vault: Vault): Promise<void> {
        const result = await decryptBlockById(id, vault);
        if (result.kind === "plaintext") {
            return; // decryptBlockById 已经把明文写回原块
        } else if (result.kind === "corrupted" || result.kind === "not-encrypted") {
            showMessage(this.i18n.corrupted, 3000, "error");
        } else if (result.kind === "needs-passphrase") {
            const passphrase = await promptPassword({
                title: this.i18n.standalonePassphrase,
                hint: this.i18n.standaloneHint,
            });
            if (passphrase === null) return;
            try {
                await updateBlock(id, await openStandaloneBlock(result.payload, passphrase));
            } catch {
                showMessage(this.i18n.corrupted, 3000, "error");
            }
        }
    }
    /** 需要解锁时弹一次密码框；仍未解锁则保持锁定。 */
    private async ensureUnlocked(): Promise<void> {
        const vault = this.requireVault();
        if (vault.isUnlocked) return;
        if (!vault.isSetup) {
            await this.setupVault();
            return;
        }
        // 加密前解锁：标题和说明按「加密」来写，避免误显示成解密/解锁
        const password = await promptPassword({
            title: this.i18n.encrypt,
            hint: this.i18n.encryptUnlockHint,
        });
        if (password === null) return;
        const ok = await vault.unlock(password);
        this.refreshTopBar();
        if (!ok) showMessage(this.i18n.wrongPassword, 3000, "error");
    }

    /**
     * 解密前总是要求输入主密码（即使保险库当前已解锁）。
     * 返回 true 表示密码校验通过、可以解密。
     */
    private async askPasswordForDecrypt(): Promise<boolean> {
        const vault = this.requireVault();
        if (!vault.isSetup) {
            await this.setupVault();
            return vault.isUnlocked;
        }
        const password = await promptPassword({title: this.i18n.unlock, hint: this.i18n.unlockHint});
        if (password === null) return false;
        const ok = await vault.unlock(password);
        this.refreshTopBar();
        if (!ok) showMessage(this.i18n.wrongPassword, 3000, "error");
        return ok;
    }

    // ───── 自定义块渲染 ─────

    private renderLockedBlock(options: {
        element: HTMLElement;
        content: string;
        setContent: (content: string) => boolean;
    }): () => void {
        const vault = this.requireVault();
        const card = new LockCard({
            element: options.element,
            content: options.content,
            vault,
            labels: {
                locked: this.i18n.lockedCard,
                decrypt: this.i18n.decrypt,
                standalone: this.i18n.standaloneCard,
                corrupted: this.i18n.corrupted,
            },
            onUnlock: () => this.askPasswordForDecrypt(),
            promptPassphrase: async () => promptPassword({
                title: this.i18n.standalonePassphrase,
                hint: this.i18n.standaloneHint,
            }),
            onDecrypted: async (id, plaintext) => {
                await updateBlock(id, plaintext);
            },
        });
        return () => card.dispose();
    }

    // ───── 设置面板 ─────

    private createSetting(): Setting {
        const setting = new Setting({
            confirmCallback: () => {
                void this.saveSettings().then(() => {
                    this.vault?.configureAutoLock(this.settings.autoLockMinutes * 60_000);
                });
            },
        });
        setting.addItem({
            title: this.i18n.author,
            description: "Liudaguo",
        });
        setting.addItem({
            title: this.i18n.changePassword,
            description: this.i18n.changePasswordHint,
            createActionElement: () => {
                const button = document.createElement("button");
                button.className = "b3-button b3-button--text";
                button.textContent = this.i18n.changePassword;
                button.addEventListener("click", () => void this.changePasswordFlow());
                return button;
            },
        });
        setting.addItem({
            title: this.i18n.autoLock,
            description: this.i18n.autoLockHint,
            createActionElement: () => {
                const select = document.createElement("select");
                select.className = "b3-select";
                for (const minutes of [0, 1, 5, 10, 30, 60]) {
                    const option = document.createElement("option");
                    option.value = String(minutes);
                    option.textContent = minutes === 0 ? this.i18n.never : `${minutes} min`;
                    if (minutes === this.settings.autoLockMinutes) option.selected = true;
                    select.appendChild(option);
                }
                select.addEventListener("change", () => {
                    this.settings.autoLockMinutes = Number(select.value);
                });
                return select;
            },
        });
        return setting;
    }

    private async changePasswordFlow(): Promise<void> {
        const vault = this.requireVault();
        if (!vault.isSetup) {
            await this.setupVault();
            return;
        }
        const current = await promptPassword({
            title: this.i18n.changePassword,
            hint: this.i18n.currentPassword,
            placeholder: this.i18n.currentPassword,
        });
        if (current === null) return;
        // 先验证当前密码，错误就停在这一步，不再弹「新密码」
        if (!(await vault.verifyPassword(current))) {
            showMessage(this.i18n.wrongPassword, 3000, "error");
            return;
        }
        const next = await promptPassword({
            title: this.i18n.changePassword,
            hint: this.i18n.newPassword,
            placeholder: this.i18n.newPassword,
            confirm: true,
        });
        if (next === null) return;
        try {
            await vault.changePassword(current, next);
            showMessage(this.i18n.passwordChanged);
        } catch (error) {
            const reason = error instanceof CryptoError ? error.reason : "";
            showMessage(reason === "wrong-key-or-tampered" ? this.i18n.wrongPassword : String(error), 5000, "error");
        }
    }
}

/** 当前编辑器里选中的块 id；没有选中时返回空数组。 */
function selectedBlockIds(): string[] {
    const ids: string[] = [];
    const selection = window.getSelection();
    if (!selection || selection.rangeCount === 0 || selection.isCollapsed) {
        return ids;
    }
    const range = selection.getRangeAt(0);
    const root = (range.commonAncestorContainer as HTMLElement).closest?.(".protyle-wysiwyg");
    if (!root) return ids;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT, {
        acceptNode: (node) => node.parentElement?.classList.contains("protyle-wysiwyg") === true
            ? NodeFilter.FILTER_ACCEPT
            : NodeFilter.FILTER_SKIP,
    });
    let node: Node | null;
    while ((node = walker.nextNode())) {
        if (range.intersectsNode(node)) {
            const id = (node as HTMLElement).getAttribute("data-node-id");
            if (id) ids.push(id);
        }
    }
    return ids;
}

/** 行内密文所在块 id。 */
function blockIdOfNode(node: Node): string | null {
    return elementOfNode(node)?.closest("[data-node-id]")?.getAttribute("data-node-id") ?? null;
}

function elementOfNode(node: Node | null | undefined): Element | null {
    if (!node) return null;
    return node.nodeType === Node.ELEMENT_NODE ? (node as Element) : node.parentElement;
}

/** 从节点向上找到它所在的思源编辑器正文根元素。 */
function editorRootOf(node: Node | null | undefined): HTMLElement | null {
    return (elementOfNode(node)?.closest(".protyle-wysiwyg") as HTMLElement | null) ?? null;
}

/** 从节点向上找到它所在的行内代码元素（span[data-type="code"]）。 */
function inlineCodeSpanFromNode(node: Node | null | undefined): HTMLElement | null {
    return (elementOfNode(node)?.closest('span[data-type="code"]') as HTMLElement | null) ?? null;
}

const ICON_SVG = `<symbol id="iconSerLock" viewBox="0 0 32 32"><path d="M24 14h-2v-4a6 6 0 0 0-12 0v4H8a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V16a2 2 0 0 0-2-2zm-12-4a4 4 0 0 1 8 0v4h-8v-4z"/></symbol>
<symbol id="iconSerUnlock" viewBox="0 0 32 32"><path d="M22 14h-2v-4a4 4 0 0 0-7.7-1.5l-1.9-.7A6 6 0 0 1 22 10v4h-10a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V16a2 2 0 0 0-2-2z"/></symbol>`;
const ICON_LOCK_SVG = `<svg class="b3-menu__icon"><use xlink:href="#iconSerLock"></use></svg>`;
const ICON_UNLOCK_SVG = `<svg class="b3-menu__icon"><use xlink:href="#iconSerUnlock"></use></svg>`;
