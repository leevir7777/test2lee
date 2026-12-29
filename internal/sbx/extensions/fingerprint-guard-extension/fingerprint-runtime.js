/*
 * fingerprint-runtime.js —— 扩展可读的每沙箱指纹运行时配置。
 *
 * 该文件由 Go 侧 WriteFingerprint 在每次启动/换种子/改语言时区时按当前
 * 沙箱种子与 Identity 重新生成（见 rc7_browser_runtime.go），并在
 * manifest.json 的 content_scripts 中位于 fingerprint-guard.js 之前加载，
 * 因此 guard 脚本执行时 globalThis.__LEE_FP__ 已就绪。
 *
 * 这里保留的是空对象兜底：若文件缺失或未被重新生成，guard 会跳过对应
 * surface 的覆盖、回退到引擎/原生值，而不是使用无条件写死的 12/8/en-US。
 */
globalThis.__LEE_FP__ = globalThis.__LEE_FP__ || {};
