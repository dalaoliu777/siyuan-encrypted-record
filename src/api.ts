/**
 * 记录加密 - 思源内核 API 薄封装
 *
 * 只放插件真正用到的调用，统一处理 code != 0 的失败路径。
 * 用 fetchSyncPost 而不是 fetchPost：需要拿到返回值，失败要能抛出来。
 */
import {fetchSyncPost} from "siyuan";

export class KernelApiError extends Error {
    readonly code: number;

    constructor(code: number, message: string) {
        super(message);
        this.name = "KernelApiError";
        this.code = code;
    }
}

async function call<T>(url: string, data: Record<string, unknown>): Promise<T> {
    const response = await fetchSyncPost(url, data);
    if (response.code !== 0) {
        throw new KernelApiError(response.code, response.msg);
    }
    return response.data as T;
}

/** 取某个块的 Markdown（kramdown）内容。 */
export async function getBlockMarkdown(id: string): Promise<string> {
    const data = await call<{ kramdown: string } | null>("/api/block/getBlockKramdown", {id});
    return data?.kramdown ?? "";
}

/** 用 Markdown 替换某个块的内容。 */
export async function updateBlock(id: string, markdown: string): Promise<void> {
    // 实测思源 3.9.0：参数是 data + dataType，不是 markdown
    await call<unknown>("/api/block/updateBlock", {id, data: markdown, dataType: "markdown"});
}

/** 取块的属性。 */
export async function getBlockAttrs(id: string): Promise<Record<string, string>> {
    const data = await call<{ attrs: Record<string, string> } | null>("/api/attr/getBlockAttrs", {id});
    return data?.attrs ?? {};
}

/** 设置块的属性（增量）。 */
export async function setBlockAttrs(id: string, attrs: Record<string, string>): Promise<void> {
    await call<unknown>("/api/attr/setBlockAttrs", {id, attrs});
}
