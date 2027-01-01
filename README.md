# YinSi DNS

**Windows 系统级加密 DNS 客户端与自建 DoH 服务。** 使用平常的 Chrome，保留登录和扩展。分别验证 Windows 与浏览器的测试查询有没有到达自己部署的服务器。网页、图片、视频和下载仍走原有网络。

Windows 11 · WPF / .NET 8 · Go · Linux / systemd · 中文界面 · 实验性版本

> **隐私边界**　保护的是域名查询。HTTPS 连接仍可能暴露站名，网络可以看到目标 IP、时间和流量。无法保证匿名、阻断所有明文查询或隐藏浏览记录。请仅在允许使用自选解析器的网络上启用。

## 工作原理

```text
Chrome 与使用系统 DNS 的程序
  ├─ 查域名 → 127.0.0.1 / ::1 → 本机服务 → HTTPS → 自建服务 → HTTPS → Cloudflare
  └─ 加载内容 ──────────────────────────→ 原来的网络 → 目标网站
```

- 本机只监听回环地址的 UDP/TCP 53。使用配对时提供的 IPv4 连接自建端点，按照域名验证 HTTPS 证书。无需部署根证书。
- 自建端点只提供 DNS、状态统计和临时测试回执。不提供网页代理。请求内容会交给 Cloudflare 上游解析。
- 面板通过单独的随机测试名核对 Windows 和 Chrome 的实际查址路径。通过一次测试只能说明该请求成功到达。浏览器检查另有一个 ECH 样本，结果只代表该样本。
- 切换前先保存网卡原有 DNS，区分自动和手动设置。运行中上游失联时转发器返回失败，不改用普通 DNS。可在断网时恢复原设置。

## 快速开始

需要 Windows 11 x64、.NET 8 SDK、一台可自行管理的 Linux 服务器、一个可用的 IPv4 地址和与域名匹配的受信任 TLS 证书。普通公共 DoH 地址没有本项目的配对和回执接口。

### 1. 部署自己的服务器

参阅 [Go 服务与 Linux 部署说明](Server/README.md)。生成独立的随机配对码，保管好证书私钥。客户端没有预置的服务器、演示账号或访问码。请避免在反向代理、监控或错误报告中记录完整请求路径。

### 2. 从源码生成客户端

在仓库根目录使用 Windows PowerShell 或 PowerShell 7 执行。

```powershell
.\Ops\Publish.ps1
```

生成的单文件程序位于 `artifacts\win-x64\YinSi-DNS.exe`。普通的框架依赖构建可用于调试界面，安装服务需要单文件发布版。当前脚本不对二进制进行商业代码签名。

### 3. 配对、开启与验证

<img src="docs/pairing.png" width="360" alt="输入服务器证书域名、IPv4 地址、HTTPS 端口和配对码的窗口">

1. 用日常 Windows 账号打开程序，点「配对服务器」。填写自己的域名、服务器 IPv4、HTTPS 端口和 64 位小写十六进制配对码。配对会检查 TLS、查址和回执接口，不会切换系统 DNS。
2. 点「开启全局保护」并核对管理员提示。服务启动和双栈测试通过后才会切换当前网卡。等待「Windows 系统 DNS」显示「已验证」。
3. 可以点「验证当前 Chrome」打开临时测试标签。不会另建浏览器资料，也不会修改账号或扩展。仅在线时重测，不要从历史记录刷新旧测试页。
4. 需要换服务器时先「关闭保护」，再进入「设置 → 更换服务器」。

## 网站隐私检测

确认 Windows 查询已验证后，从面板右上角或托盘菜单进入。可输入公网主机名，或粘贴链接。粘贴时只保留主机名，不会将帖子路径、参数和片段放入浏览器请求。

**检测本身会真实连接该主机，可能暴露站名。** 检测仅在本机保护可用时运行。先核对 Windows 随机回执，再从回环服务查询 HTTPS 记录。用支持调试管道的新版 Windows Chrome 和一次性空白资料再次核对一条随机回执，并请求目标主机默认 HTTPS 端口的 /robots.txt 响应头。禁止加载脚本、跟随跳转、子资源和下载。检测不会使用个人 Chrome 资料或打开 TCP 调试端口。

浏览器报告本次 ECH 协商成功和网站公布 ECH 配置是两件事。没有取得有效证据时保留未知状态。结果只代表测试时该主机的单次连接，不保证日常浏览器、子域名、历史连接或其他程序使用 ECH。

## 恢复原网络

**退出面板和重启电脑都会保留已启用的服务。** 同一网卡切换 Wi-Fi 后设置仍保留，其他 Windows 账号也会受影响。停止保护或卸载前，请点「关闭保护」或「设置 → 恢复原网络」。恢复后可能重新使用普通 DNS。

面板打不开时，在管理员 PowerShell 中从仓库根目录运行以下命令。它只恢复本工具管理的网卡，退出码 0 表示已完成或没有待恢复的配置。

```powershell
$p = Start-Process -FilePath (Resolve-Path '.\artifacts\win-x64\YinSi-DNS.exe').Path -ArgumentList '--restore-dns' -WindowStyle Hidden -PassThru -Wait
$p.ExitCode
```

恢复失败会保留备份。请先重新连接原网卡并重试，避免在 DNS 还指向本机时手动删除服务。无法恢复时，核对 Windows 网络设置中的 DNS 服务器分配，用原来的自动或静态配置恢复。

## 数据和兼容性

| 项目 | 行为 |
| --- | --- |
| 网卡 | 适用于单张活动物理 Wi-Fi 或有线网卡，需要双栈支持和 IPv4 网关。已有本机 DNS、VPN、多网卡、组织策略及自定义 DNS 模板可能阻止启用。 |
| 特殊网络 | 未为内网域名和认证门户设置例外。遇到访问故障可离线恢复。自带解析器、代理、局域网发现和缓存结果可能绕过本服务。 |
| 配对数据 | 用户配置在 `%LOCALAPPDATA%\YinSiCommunity` 下用当前用户 DPAPI 保护。开启期间另存服务专用密文，通过服务 SID 和文件权限限制读取。 |
| 系统状态 | 服务名为 `YinSiCommunityDns`，使用 LocalService 运行。网卡备份位于 `HKLM\SOFTWARE\YinSiCommunity\Dns`，不含配对码。 |
| 检测 | 系统和浏览器使用随机的 `example.org` 测试子域。Chrome 检测会另外联系 `crypto.cloudflare.com`。不会读取浏览历史。 |
| 统计 | 面板中的网卡流量包含其他软件。服务端累计的 DNS 字节只包含成功请求与应答报文，含自检，未计入 HTTPS 等额外开销。 |

## 检查与开发

```powershell
dotnet run -c Release --project Checks\AdapterProbe
dotnet run -c Release --project Checks\RelayProbe
dotnet run -c Release --project Checks\NetworkProbe
dotnet run -c Release --project Checks\SiteProbe
dotnet run -c Release --project Checks\SiteDnsProbe
```

后两项默认离线验证网址处理、DNS 报文和连接结果判读。前两项默认通过模拟网卡、协议样例和临时本机端口进行检查，第三项只读网络与防火墙状态。完成配对后可给 RelayProbe 增加 `-- --live`，通过临时端口验证自己部署的端点。Windows 服务安装和网卡写入需要另行进行有管理员权限的集成测试。Go 测试在 Server 目录执行 `go test ./...`。

提交问题时请去掉域名、IP、配对码、完整路径、浏览记录和截图中的个人信息。不要提交本机配置、密钥或签发的证书。
