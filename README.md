# 记录加密 · 思源笔记插件

作者：Liudaguo

**只加密你选中的那几句话。** 同一段里其它文字保持明文；需要时也能加密整个块。

![记录加密预览](https://gitee.com/liliesp/siyuan-encrypted-record/raw/main/preview.png)

![记录加密功能演示](https://gitee.com/liliesp/siyuan-encrypted-record/raw/main/demo.webp)

AES-256-GCM · PBKDF2-SHA256 · 主密码只驻留内存 · [MIT 开源](LICENSE)

[GitHub](https://github.com/dalaoliu777/siyuan-encrypted-record) · [Gitee 镜像](https://gitee.com/liliesp/siyuan-encrypted-record) · [链滴教程帖](https://ld246.com/article/1798198547663) · [报告问题](https://github.com/dalaoliu777/siyuan-encrypted-record/issues)

> 上方图片为原创界面示意，示例文字为虚构，不包含任何真实笔记内容。

## 为什么用它

- **只藏选中的文字**：行内加密后，只有被选中的部分会变成「🔒 已加密」徽标，同一段的其它文字照常显示
- **每次解密都要密码**：即使保险库刚刚解锁过，点开徽标仍会重新要求输入主密码
- **整块也能加密**：右键块图标，可加密整个块；旧的整块锁卡片继续兼容
- **纯本地、可同步**：密文写回思源文档；密钥包裹数据随思源同步，换设备后用同一主密码可解开
- **主密码不落盘**：主密码只驻留内存，可设置无操作自动锁定

## 安装

**要求：思源笔记 3.8.4 或更新版本。**

### 从思源集市安装（推荐）

1. 打开思源 → **集市 → 插件**
2. 搜索「记录加密」或「Encrypted Record」
3. 点击安装

### 手动安装

从 [GitHub 最新 Release](https://github.com/dalaoliu777/siyuan-encrypted-record/releases/latest) 或 [Gitee Releases](https://gitee.com/liliesp/siyuan-encrypted-record/releases) 下载 `package.zip`：

1. 思源 → 集市 → 已下载
2. 「安装本地包」→ 选择 `package.zip`
3. 启用「记录加密」

### 从源码构建

```bash
pnpm install
pnpm build
```

把 `dist/` 打包为 `package.zip`（`plugin.json` 必须在 zip 根目录），再按上面的手动安装步骤安装。

## 使用

1. **行内加密**：选中同一块内的一句话 → 右键「加密选中文字」，或点顶栏锁图标
2. **设置主密码**：首次加密时会要求设置
3. **解密**：点击「🔒 已加密」徽标 → 输入主密码 → 明文回到原位
4. **整块加密**：右键块图标 →「加密整个块」
5. **快捷键**：`⌥⇧⌘E` 加密选中文字，`⌥⇧⌘D` 解密，`⌥⇧⌘L` 锁定 / 解锁保险库

## 安全边界与限制

- 不能加密图片 / 附件，只能加密文本
- 行内加密只能选同一个块内的一段文字，不能跨块、跨行，也不能是代码 / 公式 / 表格里的文字
- 不能阻止拥有内核 API 权限的程序在解锁后读取内存中的明文
- 加密**之前**的历史快照仍是明文——这是思源快照机制决定的，重要内容请在加密前清理历史
- `vault.json` 里只存盐、迭代次数和**被主密码包裹的 DEK**（不含主密码），会随思源同步；换设备后用同一主密码即可解开
- 选区碰到已加密徽标时会拒绝再次加密，避免把密文当作明文二次加密
- 没有选区时，点顶栏锁图标只提示「请先选中一段文字」，不会弹解锁框

## 安全模型

| 项 | 取值 |
|---|---|
| 密钥派生 | PBKDF2-SHA256，310 000 次迭代，16 字节随机盐 |
| 加密 | AES-256-GCM，12 字节随机 IV，128 位认证标签 |
| 密钥结构 | 主密码 → KEK；KEK 包裹随机 DEK；DEK 加密所有记录 |
| 改密码 | 用旧密码解出 DEK，用新 KEK 重包；DEK 不变，已加密记录无需重加密 |
| 密文格式 | `SYER` 魔数 + 版本 + 模式 + 盐（仅独立口令）+ IV + 密文，base64url |
| 行内密文 | 思源行内代码里的 `SERENC1:<payload>`，与块级共用同一套 payload 和密钥 |

## 开发

```bash
pnpm test        # 纯逻辑单元测试，零依赖
pnpm typecheck   # tsc
pnpm build       # esbuild → dist/
```

当前为 **v1.31.0**。问题与建议请到 [Issues](https://github.com/dalaoliu777/siyuan-encrypted-record/issues) 反馈。
