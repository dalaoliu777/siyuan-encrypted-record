/**
 * 记录加密 - 对话框
 *
 * 只负责「问用户要一个密码」这一件事，返回 Promise<string | null>。
 * 取消、Esc、点遮罩关闭都视为 null。
 */
import {Dialog} from "siyuan";

export interface PasswordPromptOptions {
    title: string;
    /** 对话框正文说明 */
    hint?: string;
    /** 确认按钮文字 */
    confirmText?: string;
    /** 输入框占位符 */
    placeholder?: string;
    /** 需要二次确认（设置新密码时） */
    confirm?: boolean;
}

export function escapeHtml(text: string): string {
    return text.replace(/[&<>"']/g, (c) => {
        return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c] as string;
    });
}

/**
 * 弹出密码输入框。resolve 密码字符串；用户取消则 resolve null。
 * 使用二次确认时，两次输入不一致会阻止关闭并提示。
 */
export function promptPassword(options: PasswordPromptOptions): Promise<string | null> {
    const {title, hint = "", confirmText = "确定", placeholder = "", confirm = false} = options;
    return new Promise((resolve) => {
        const dialog = new Dialog({
            title,
            width: "320px",
            content: `<div class="b3-dialog__content serif-dialog">
    ${hint ? `<p class="ft__on-surface">${escapeHtml(hint)}</p>` : ""}
    <div class="fn__flex config__item" style="padding: 8px 0 0">
        <input class="b3-text-field fn__flex-1" type="password" autocomplete="off"
               placeholder="${escapeHtml(placeholder)}" data-role="password" />
    </div>
    ${confirm ? `<div class="fn__flex config__item" style="padding: 8px 0 0">
        <input class="b3-text-field fn__flex-1" type="password" autocomplete="off"
               placeholder="${escapeHtml(placeholder)}" data-role="confirm" />
    </div>` : ""}
    <div class="b3-dialog__action">
        <button class="b3-button b3-button--cancel" data-role="cancel">${escapeHtml(confirmText === "确定" ? "取消" : "Cancel")}</button>
        <div class="fn__space"></div>
        <button class="b3-button b3-button--text" data-role="ok">${escapeHtml(confirmText)}</button>
    </div>
    <div class="ft__error" data-role="error" style="display:none"></div>
</div>`,
            destroyCallback: (options) => {
                // 用户按 Esc / 点遮罩关闭：没有 password 字段，视为取消
                resolve(typeof options?.password === "string" ? options.password : null);
            },
        });

        const root = dialog.element;
        const passwordInput = root.querySelector('[data-role="password"]') as HTMLInputElement;
        const confirmInput = root.querySelector('[data-role="confirm"]') as HTMLInputElement | null;
        const errorBox = root.querySelector('[data-role="error"]') as HTMLElement;
        const cancelBtn = root.querySelector('[data-role="cancel"]') as HTMLButtonElement;
        const okBtn = root.querySelector('[data-role="ok"]') as HTMLButtonElement;

        const submit = () => {
            const value = passwordInput.value;
            if (confirm && confirmInput && value !== confirmInput.value) {
                errorBox.textContent = "两次输入不一致";
                errorBox.style.display = "";
                return;
            }
            dialog.destroy({password: value});
        };

        okBtn.addEventListener("click", submit);
        cancelBtn.addEventListener("click", () => dialog.destroy());
        dialog.bindInput(passwordInput, submit);
        if (confirmInput) {
            confirmInput.addEventListener("keydown", (event) => {
                if (event.key === "Enter") {
                    event.preventDefault();
                    submit();
                }
            });
        }
        passwordInput.focus();
    });
}
