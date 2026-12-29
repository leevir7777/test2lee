# Lee Sandbox 长期维护约定

- 后续需求默认同时覆盖 Windows x64、macOS Apple Silicon 和 macOS Intel。界面、信息层级、操作路径、设置语义、版本和品牌保持一致。需要平台特性时用原生实现，不展示另一系统专有的不可用按钮，不静默退回直连或扩大宿主授权。
- 当前产品入口为 cmd/leesandbox 和 cmd/sbx。共享实现放在 internal/sbx 和 internal/sbx/web。Mac 的原生外壳使用 WKWebView，Windows 使用 WebView2。保持同一份前端，按平台做最小差异适配。同步维护中英文资源。
- 每个改动同时做 Windows 回归和两种 Darwin 架构的编译检查。对原生窗口、签名、文件授权、虚拟机、网络和退出分别验证。交叉编译只证明编译通过。没有运行的场景如实记录。
- 交付从同一 Git 提交和 VERSION 生成。同步检查 internal/sbx/version.go。使用 .github/workflows/sbx-windows.yml 在 GitHub Actions 同时构建 Windows EXE 与 ZIP、两种 macOS DMG 与 ZIP，保留各自 SHA-256。任一平台失败时先查日志修复并重跑，不将单个平台成功写成全平台交付。
- 新版本前检查凭据、配置与包清单，禁止提交 SSH 密钥、节点、令牌、账号资料、诊断原文、个人目录和运行状态。只打包应用所需的文件。构建和对外发布是独立操作。保留既有授权和仓库可见性，不自动把仓库或构建产物公开。
- 使用用户授权的 GitHub CLI 和 GitHub Actions 进行迭代。工作流默认只读，在受控的分支或手动触发下运行。不要向非受信任的 PR 提供发布凭据。
