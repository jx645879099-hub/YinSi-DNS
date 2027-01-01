# 自建 YinSi DoH 服务

Linux + systemd 运行示例。需要支持 `LoadCredential=` 和 `%d` 的 systemd、Go 1.26 或更新版本、OpenSSL、可通过 IPv4 访问的服务器，以及一个自己管理的域名和受信任的 HTTPS 证书。客户端必须填写与证书匹配的主机名。签发和续期请使用自己的证书管理工具。

## 1. 编译与安装

请在已克隆的项目根目录运行。先确认没有占用 TCP 8443 的其他服务，并确认示例目录与单元名没有和现有安装冲突。以下命令适用于首次安装。

```sh
cd Server
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o yinsi-doh .
sudo install -m 0755 yinsi-doh /usr/local/bin/yinsi-doh
sudo install -d -o root -g root -m 0700 /etc/yinsi-doh
sudo install -m 0644 ../deploy/yinsi-doh.service /etc/systemd/system/yinsi-doh.service
```

## 2. 准备证书和随机配对码

将下面两条命令中的证书源路径替换成自己的实际路径。不要把证书、私钥或配对码保存在仓库中。

```sh
sudo install -o root -g root -m 0600 /path/to/fullchain.pem /etc/yinsi-doh/fullchain.pem
sudo install -o root -g root -m 0600 /path/to/privkey.pem /etc/yinsi-doh/privkey.pem
sudo sh -c 'umask 077; set -C; openssl rand -hex 32 > /etc/yinsi-doh/token'
```

最后一条命令避免覆盖已有的配对码。文件内容是 64 位小写十六进制，请通过自己信任的安全渠道取用。不要在工单、日志、截图或命令行参数中出现配对码。任何获得完整地址的人都可以使用你的服务。当前实现每台服务器只支持一个共享访问码。

## 3. 启动与验证

```sh
sudo systemd-analyze verify /etc/systemd/system/yinsi-doh.service
sudo systemctl daemon-reload
sudo systemctl enable --now yinsi-doh.service
sudo systemctl is-active yinsi-doh.service
```

[示例服务单元](../deploy/yinsi-doh.service) 监听全部 IPv4 接口的 TCP 8443。独立运行二进制时默认只监听本机。根据需要在主机和云防火墙中允许可信客户端访问该端口。无需开放公网 53。上游只需能通过 TCP 443 访问 Cloudflare 的 1.1.1.1 和 1.0.0.1。

把下方域名和示例 IPv4 替换为自己的值，确认无需关闭证书验证即可连接。没有配对码时预期返回 404。

```sh
curl --resolve dns.example.com:8443:192.0.2.1 -o /dev/null -sS -w '%{http_code}\n' https://dns.example.com:8443/dns-query
```

回到 Windows 端，填写域名、IPv4、端口和配对码，点击「验证并保存」。服务直接提供 HTTPS。若改用反向代理，注意禁用可能记录完整请求路径、查询参数和报文的日志，凭据位于 URL 路径。

## 4. 运行和维护

- 程序接受一个标准 DNS 问题的 DoH GET 或 POST，请求和应答格式见 [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html)。拒绝区域传输、多问题请求和 EDNS Client Subnet。
- 私有路径包含 `dns-query`、只读统计 `stats` 和随机回执 `probe` 三个接口。统计保存在内存，重启后清零。随机检测标识有数量和时间上限。服务不保存域名历史，不提供网页代理。
- 转发器按配置连接 Cloudflare，校验证书，不做明文回退。上游能看到查询和服务器的出口地址。请自行评估这种信任关系。
- 证书续期后，更新这里的两份证书文件并执行 `sudo systemctl restart yinsi-doh.service`。服务启动时读取凭据，示例不会自动签发或更新证书。
- 凭据泄露时先让各客户端恢复网络，在服务端换用新的独立随机配对码并重启服务，再逐台重新配对。不要同时停用所有可用的解析路径。
- 下线前先在 Windows 上恢复原网络，再执行 `sudo systemctl disable --now yinsi-doh.service`。
