import {build} from "esbuild";
import {copyFile, mkdir, rm} from "node:fs/promises";

await rm("dist", {recursive: true, force: true});
await mkdir("dist", {recursive: true});
await mkdir("dist/i18n", {recursive: true});

await build({
    entryPoints: ["src/index.ts"],
    bundle: true,
    // 思源插件以 CommonJS 方式加载；`siyuan` 由宿主通过 require 注入，不打进包
    format: "cjs",
    target: "es2020",
    outfile: "dist/index.js",
    external: ["siyuan"],
});

await copyFile("src/index.css", "dist/index.css");
await copyFile("i18n/en.json", "dist/i18n/en.json");
await copyFile("i18n/zh_CN.json", "dist/i18n/zh_CN.json");
await copyFile("plugin.json", "dist/plugin.json");
await copyFile("README.md", "dist/README.md");
await copyFile("LICENSE", "dist/LICENSE");
await copyFile("icon.png", "dist/icon.png");
await copyFile("preview.png", "dist/preview.png");
await copyFile("demo.webp", "dist/demo.webp");
console.log("built dist/");
