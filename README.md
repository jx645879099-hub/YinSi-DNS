# YinSi DNS

**Windows 系统级加密 DNS 客户端与自建 DoH 服务。** 使用平常的 Chrome，保留登录和扩展。分别验证 Windows 与浏览器的测试查询有没有到达自己部署的服务器。网页、图片、视频和下载仍走原有网络。

0.3.1 · Windows 11 · WPF / .NET 8 · Go · Linux / systemd · 中文界面 · 实验性版本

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

## 登录后静默运行

在「设置」里打开「登录 Windows 后仅在托盘运行」。登录时只启动托盘图标与连接监测。网络尚未就绪时会自动重试。重复的登录启动命令不会打开面板。

- 点击托盘盾牌或双击程序可打开面板。点 × 或最小化会收回托盘。
- 右键托盘选择「退出面板」可结束监测，不会停止已开启的 DNS 服务。
- 已开启的服务随 Windows 启动，不需要勾选第二个「未开启保护时，启动工具尝试开启」选项。该选项仅用于尚未开启保护时申请授权。

## 网站隐私检测

确认 Windows 查询已验证后，从面板右上角或托盘菜单进入。可输入公网主机名，或粘贴链接。粘贴时只保留主机名，不会将帖子路径、参数和片段放入浏览器请求。

1. 点「DNS 预检」先核对 Windows 随机回执，再查询 HTTPS 记录。不会启动 Chrome 或连接目标站点。未命中缓存时，解析服务可以看到域名。
2. 可选的「实测连接」会真实连接主机，可能暴露站名。若不能接受，停在第一步。更改域名、换网、超过两分钟或已经实测过，都需重新预检。
3. 实测使用支持调试管道的新版 Windows Chrome 和一次性空白资料，再次核对随机回执，并请求默认 HTTPS 端口的 /robots.txt 响应头。禁止加载脚本、跟随跳转、子资源和下载。检测不会使用个人 Chrome 资料或打开 TCP 调试端口。

浏览器报告本次 ECH 协商成功和网站公布 ECH 配置是两件事。没有取得有效证据时保留未知状态。结果只代表测试时该主机的单次连接，不保证日常浏览器、子域名、历史连接或其他程序使用 ECH。

## 恢复原网络

**退出面板和重启电脑都会保留已启用的服务。** 同一网卡切换 Wi-Fi 后设置仍保留，其他 Windows 账号也会受影响。停止保护或卸载前，请点「关闭保护」或「设置 → 恢复原网络」。恢复后可能重新使用普通 DNS。

面板打不开时，在管理员 PowerShell 中从仓库根目录运行以下命令。它只恢复本工具管理的网卡，退出码 0 表示已完成或没有待恢复的配置。

```powershell
$p = Start-Process -FilePath (Resolve-Path '.\artifacts\win-x64\YinSi-DNS.exe').Path -ArgumentList '--restore-dns' -WindowStyle Hidden -PassThru -Wait
$p.ExitCode
```

恢复失败会保留备份。请先重新连接原网卡并重试，避免在 DNS 还指向本机时手动删除服务。无法恢复时，核对 Windows 网络设置中的 DNS 服务器分配，用原来的自动或静态配置恢复。

## 网络选项和自检

保护运行期间，点「网络选项 → 保存并应用」，同一 Windows 账号授权后才会更新后台。旧服务显示「升级后台服务 → 升级并应用」。升级期间解析可能暂停几秒，不写网卡 DNS。若验证失败，程序尝试恢复旧服务。断电或强行中断更新后请用「设置 → 恢复原网络」恢复，再重新开启。

| 功能 | 行为 |
| --- | --- |
| 加密 DNS 自检 | 每分钟或点击「重新检测」实测一次 example.org 的 A 记录，显示最近成功时间、最近最多 10 次测试的成功率。读取服务器计数不更新查址耗时。自检包括必要的连接建立和故障切换，不代表所有 DNS 请求的平均速度。 |
| 内网例外 | 默认关闭。仅在了解公司内网配置时填写私有 IPv4 DNS 和最多 16 个域名后缀。仅匹配完整域名及其子域，普通域需要至少三段。绑定 Windows 网络档案与网卡，使用明文 DNS，公司能看到匹配的查询。换网、无法识别网络或内网服务器失效时拒绝相应解析，不交给公网解析器。不处理单标签和自动内网发现。 |
| 加密备用 | 默认未配对。需另一台受信任、运行同款服务的服务器。先请求主服务器，超时、通信错误、应答异常或 SERVFAIL 时才尝试备用。NXDOMAIN 和 REFUSED 已有明确结果，不再转发。切换成功后优先使用备用 20 秒，再尝试主服务器。配对和核验随机回执会单独联系服务器。 |
| 内存缓存 | 默认开启。只复用主服务器合格的 A、AAAA、HTTPS 正向应答，最多 512 条，按记录有效期保存且不超过 5 分钟。网络地址或可用性改变、服务重启时清空。内网、备用、随机验证和失败回答不存入缓存。不写域名日志或缓存文件。 |

缓存直接引用微软的 [Microsoft.Extensions.Caching.Memory](https://github.com/dotnet/runtime/tree/81cabf2857a01351e5ab578947c7403a5b128ad1/src/libraries/Microsoft.Extensions.Caching.Memory) 8.0.1，许可证见[第三方说明](THIRD_PARTY_NOTICES.md)。域名匹配和故障处理参考 [ctrld](https://github.com/Control-D-Inc/ctrld) 和 [dnsproxy](https://github.com/AdguardTeam/dnsproxy) 的设计，使用本项目的 Windows 服务、配对和回执接口实现。

## 数据和兼容性

| 项目 | 行为 |
| --- | --- |
| 网卡 | 适用于单张活动物理 Wi-Fi 或有线网卡，需要双栈支持和 IPv4 网关。已有本机 DNS、VPN、多网卡、组织策略及自定义 DNS 模板可能阻止启用。 |
| 特殊网络 | 不自动为内网和认证门户创建例外。遇到访问故障可离线恢复。自带解析器、代理、局域网发现和缓存结果可能绕过本服务。 |
| 配对数据 | 用户配置在 `%LOCALAPPDATA%\YinSiCommunity` 下用当前用户 DPAPI 保护。开启期间另存服务专用密文，通过服务 SID 和文件权限限制读取。 |
| 系统状态 | 服务名为 `YinSiCommunityDns`，使用 LocalService 运行。网卡备份位于 `HKLM\SOFTWARE\YinSiCommunity\Dns`，不含配对码。 |
| 检测 | 系统和浏览器使用随机的 `example.org` 测试子域。Chrome 检测会另外联系 `crypto.cloudflare.com`。不会读取浏览历史。 |
| 统计 | 面板中的网卡流量包含其他软件。主备切换时重新计算基数。服务端累计的 DNS 字节只包含成功请求与应答报文，含自检，未计入 HTTPS 等额外开销。 |

## 检查与开发

```powershell
dotnet run -c Release --project Checks\AdapterProbe
dotnet run -c Release --project Checks\RelayProbe
dotnet run -c Release --project Checks\NetworkProbe
dotnet run -c Release --project Checks\SiteProbe
dotnet run -c Release --project Checks\SiteDnsProbe
```

新增的检查使用模拟应答、本机回环或临时目录。可在 RouteProbe 命令后追加 -- --wait 验证 20 秒后的主服务器恢复。

```powershell
dotnet run -c Release --project Checks\CacheProbe
dotnet run -c Release --project Checks\HealthProbe
dotnet run -c Release --project Checks\LanProbe
dotnet run -c Release --project Checks\RouteProbe
dotnet run -c Release --project Checks\UpgradeProbe
```

SiteProbe 与 SiteDnsProbe 默认离线验证网址处理、DNS 报文和连接结果判读。AdapterProbe 和 RelayProbe 默认通过模拟网卡、协议样例和临时本机端口进行检查，NetworkProbe 只读网络与防火墙状态。完成配对后可给 RelayProbe 增加 `-- --live`，通过临时端口验证自己部署的端点。Windows 服务安装和网卡写入需要另行进行有管理员权限的集成测试。Go 测试在 Server 目录执行 `go test ./...`。

### 托盘启动测试

在 Windows 上运行以下命令。测试使用独立的实例名，模拟登录未联网、网络恢复、第二次静默启动、手动唤起、收回托盘及退出。它不会修改开机启动项或网卡设置。已配对且正在保护时会执行连接检测。

~~~powershell
dotnet build .\Desktop\YinSi.csproj -c Release -p:TrayTest=true
$test=(Resolve-Path .\Desktop\bin\Release\net8.0-windows\TrayProbe.exe).Path
$work=(New-Item -ItemType Directory -Force -Path .\test-output\tray).FullName
$proc=Start-Process -FilePath $test -ArgumentList '--tray' -WindowStyle Hidden -WorkingDirectory $work -PassThru -Wait
Get-Content -LiteralPath (Join-Path $work 'tray-check.txt')
if ($proc.ExitCode) { throw 'Tray test failed' }
~~~

提交问题时请去掉域名、IP、配对码、完整路径、浏览记录和截图中的个人信息。不要提交本机配置、密钥或签发的证书。
