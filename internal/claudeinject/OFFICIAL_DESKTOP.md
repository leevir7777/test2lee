# Windows 版 Claude Desktop 的固定版本与本地导入

Lee 使用 Anthropic 发布的 [Claude Desktop 20.3155.1.0 x64 完整 MSIX](https://downloads.claude.ai/releases/win32/x64/20.3155.1/Claude-36341367c8cb1f07dc05a61b28902830e86018f4.msix)，程序版本为 20.3155.1。完整包 SHA-256 为 `e15bd89b5847bfb37f310eea81508a768a30c9156756bf9a1e3d44b93942b6d9`。

通过 Lee 安装时，即使 Windows 已有更新版，也能将固定版安装到 Lee 的独立目录。Lee 不注册 Windows 应用，不更换默认程序，也不关闭正在使用的窗口。手动执行以下 CLI 导入时仍会检查系统安装，检测到更高版本就会拒绝导入。两条路径都保留独立目录的防降级检查。

```text
sandbox.exe claude-desktop --help
sandbox.exe claude-desktop --import-msix "D:\Downloads\Claude.msix" --json
sandbox.exe claude-desktop --audit --json
```

从 Lee 提供的 CLI 执行。开发构建若命名为 `sbx.exe`，按实际文件名调用。路径必须指向本地、可读、未修改的完整原包。当前包大小为 318793000 字节，展开的客户端共 820355446 字节。请预留足够的磁盘空间。离线环境若无法从 Windows 本地信任数据验证发布者，导入会中止。

默认目录为 `%LOCALAPPDATA%\LeeSandbox\official-clients\Claude_20.3155.1.0_x64__pzs8sxrjxfjjc\app`。如果已配置 `LEE_SANDBOX_LOCAL`，它取代 `%LOCALAPPDATA%\LeeSandbox`。保存工作并关闭沙箱内的旧客户端后再打开，Lee 优先使用独立目录的固定版。若目录损坏，Lee 会拒绝启动。仅当独立目录不存在时才按系统安装版本查找。用 `--audit --json` 查看当前选择及其校验结果。导入回执只证明本地文件通过核验，不代表登录页已经加载或账号可用。

相同版本再次导入会复核原件并返回 `already_present=true`。若同名目录有缺件、额外文件、链接或内容变化，命令会拒绝覆盖。请先保留现场并排查冲突，不要将补丁修复命令用于该独立客户端。

## 开发者接入新原包

1. 使用隔离目录保留一份未经改写的官方 x64 MSIX。独立核验包签名、Windows 信任链和发布者组织 `Anthropic, PBC`，记录包 SHA-256、大小和来源。对包内 `app/claude.exe` 再次核验签名与 PE 数字版本。打开 `AppxManifest.xml`，核对唯一产品身份、架构、完整四段版本、发行商、应用入口和包家族。非零修订号有独立身份，不要截断或借用其他版本的校验数据。
2. 按 `msix_windows.go` 的路径规则逐个核对容器成员。当前归档共 188 项，109 项在 `app/` 下。URL 编码只解码一次，三个 `%40` 应成为路径名中的 `@`。拒绝非本地路径、盘符、设备名、路径穿越、重解析点、大小写冲突及未经审核的成员。审核原包变化后，再更新数量、大小和元数据范围。
3. 在隔离目录按安装语义还原客户端，逐文件计算 SHA-256，再与归档内容交叉核对。清单格式为小写 64 位十六进制摘要、两个空格、相对 `app/` 的正斜杠路径。按路径排序，以 UTF-8 保存到 `assets/windows-original-<版本>.sha256`。仅提交摘要和测试，不提交 MSIX、程序文件或用户资料。
4. 同步更新固定下载地址、`official.go` 的版本和包名、`official_windows.go` 的嵌入清单与文件数、`msix.go` 的完整包摘要和长度、`msix_windows.go` 的产品校验、CLI 帮助和测试。若保留旧独立版本，按独立版本分别管理清单和根目录。不得让新版继承旧补丁契约。所有候选版本都必须通过完整原件与签名核验。
5. 在 Windows 以临时副本执行下面的测试。设置 `LEE_QA_MSIX29` 指向隔离的 MSIX 副本，设置 `LEE_QA_ORIGINAL28` 指向另一套已解码原件的测试根。两个开关仅选择测试材料，不改变产品验证条件。未配置时对应实物测试会跳过。检查日志，确保发布验证包含实物测试。

```text
go test -count=1 -run "Test(Managed62|MSIX29|Desktop28|ClaudeDesktopImport29|Maintenance21CLI)" -v ./internal/claudeinject ./cmd/sbx ./internal/sbx
go vet ./internal/claudeinject ./cmd/sbx
```

确认导入使用同卷私有暂存目录，复核全部文件后只执行一次禁止覆盖的目录重命名。复测首次导入、幂等、目标冲突、篡改、异常中断和更高版本防回退。最后在独立测试沙箱中核验实际语言、代理归属和登录控件，分别记录文件校验与界面验证结果。
