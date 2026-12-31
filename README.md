# Mudi 7 双栈透明代理部署手册

已核验的设备为 GL-E5800，原厂固件 4.10.4，构建号 1109，Linux 5.15.170-perf。安装脚本会检查设备和固件，请勿跳过检查。构建机使用 Windows x64 和 Python 3.11 以上版本。无需 pip、Go、LuCI 或在线安装内核模块。

**先用一台非管理终端试点。** 最好从另一台直连 LAN 的电脑管理设备。默认只接管明确列出的 MAC。安装、试运行和开机启用是三个独立操作。本项目不会自动重装。回滚步骤见本文末节。

## 1　项目结构

### 流量如何转发

- 默认仅处理从 `br-lan` 进入的受管终端流量。路由器管理页、TCP 22 和本地网段保持直连，路由器自身发起的代理连接不会再次进入 LAN 分类链。
- nftables 根据 IPv4 和 IPv6 目标地址分流。默认国内地址直连，其他公网 TCP 和 UDP 经 TPROXY 交给 sing-box。IPv6 代理流量在连接跟踪前分类，透明回包也使用 `notrack`，避免高通平台在握手后接管这类连接。
- 受管终端的 TCP 和 UDP 53 请求重定向到 sing-box。默认国内域名使用直连 DoH，其他公网域名使用代理 DoH。端口 853 和规则中列出的解析器的 443 端口优先走代理。应用自行使用的其他加密 DNS 仍按目标地址分流。
- 代理监听丢失时，保护规则阻止受管代理流量直接转发。主动执行 `rollback` 会移除保护并恢复直连。

### 文件说明

| 路径 | 用途 |
| --- | --- |
| [settings.example.json](settings.example.json) | 四条线路的字段示例。地址与凭据无效，不能直接上线 |
| [build.py](build.py) 和 [config.py](config.py) | 生成配置、双栈集合、校验清单和安装包 |
| [fetch_assets.py](fetch_assets.py) 和 [assets/lock.json](assets/lock.json) | 下载并校验指定版本的核心和规则库 |
| [router/policy.nft.in](router/policy.nft.in) | 分类表 inet mudi_sb、独立的保护表 inet mudi_lock、双栈透明代理和 DNS |
| [router/input.nft](router/input.nft) | fw4 INPUT 限速之前的窄范围放行 |
| [router/service](router/service) 和 [router/control](router/control) | procd、限时试运行、网络状态核对、回滚及卸载 |
| [router/install.sh](router/install.sh) | 固件及资源预检，校验后暂存，拒绝覆盖旧版本 |
| [node_ssh.py](node_ssh.py) | 可选的 VPS 节点检查工具，使用操作者提供的 OpenSSH 别名，不输出凭据 |
| [selector.py](selector.py) | 通过 SSH 隧道查看和切换 LA02 |
| [inspect.sh](inspect.sh) | 只读采样，输出规则计数、默认接口、内存和功耗原始读数 |
| [tests/](tests/) | 离线单元测试、隔离网络测试和实机探测脚本 |

使用官方 [sing-box v1.14.12](https://github.com/SagerNet/sing-box/releases/tag/v1.14.12)。路由器使用静态链接的 `linux-arm64-musl` 文件。常规 ARM64 压缩包中的程序需要 glibc 加载器，原厂镜像仅有 musl。随附 [sing-box 上游许可](assets/LICENSE)。本地校验工具为同版 Windows x64 核心。

## 2　在项目中准备私有配置

在 PowerShell 中进入项目根目录。首次运行需要联网下载核心和规则库。下载脚本核对压缩包和文件的 SHA-256，后续可使用已校验的本地文件离线构建。演示和单元测试无需连接路由器或 VPS。

```powershell
python -B fetch_assets.py
python -B build.py demo
python -B -m unittest discover -s tests -v
```

构建后可在本地查看 `dist/demo/config.json` 和 `dist/demo/policy.nft`。演示目录缺少安装用核心，安装脚本也会拒绝 demo 模式。

Windows 构建和上述单元测试无需固件。可选的 [原厂脚本检查](tests/control_checks.py) 和 [生命周期测试](tests/lifecycle.py) 依赖额外的 Linux 测试工具和原厂固件文件，项目不附带固件。

实机探测脚本 `tests/live.py` 和 `tests/direct_speed.py` 默认使用原厂 LAN 地址。若已修改，请先用 `$env:MUDI_ROUTER = Read-Host '路由器 LAN IPv4 地址'` 指定。测速脚本会访问公共测速目标并消耗流量。

首次创建私有配置。已有 private.json 时请保留原文件。

```powershell
if (-not (Test-Path -LiteralPath .\private.json)) {
    Copy-Item -LiteralPath .\settings.example.json -Destination .\private.json
}
```

在本机编辑 `private.json`。公开发布时只使用已审核的 Git 提交或 `git archive` 导出的源码。不要直接压缩工作目录，也不要上传私有配置、`dist/`、`.work/` 或安装包。

| 字段 | 需要填写的值 |
| --- | --- |
| clients | 一台或多台试点终端当前连接所用的 MAC。注意 Wi-Fi 私有 MAC 和 USB RNDIS 的 MAC 不同 |
| bypass_clients | 永久排除的设备。整网部署建议填入管理电脑的 MAC |
| force_proxy、force_direct | 可选 IPv4 或 IPv6 目标 CIDR，单地址使用 /32 或 /128。要求网段地址，禁止默认路由 |
| nodes | 保留有凭据的线路，至少一条，其余示例对象删除 |
| default | 已有节点的 tag 或 AUTO。节点标签唯一，不使用 LA02、AUTO、DIRECT |
| server、port、sni | 真实服务器公网 IP、端口和 TLS 主机名。节点地址限定 IP，避免引导解析循环 |
| hysteria2 | 填 password 和 spki_base64。默认 BBR standard，不指定固定上下行速率 |
| vless | 填 uuid、REALITY public_key、short_id 和 fingerprint。使用 Vision、XUDP 和 uTLS |

**可选的 VPS 检查。** 已核验 SSH 主机指纹并配置好别名后，可运行下面的命令。脚本只支持使用 systemd 凭据目录的 `hysteria-server.service` 和 `xray.service`，要求四条线路与示例对应，服务端需有 Python 3 和 cryptography。检查只验证参数格式，不写入私有配置，不测试网络连通性。REALITY 私钥留在服务端。其他部署方式请直接填写配置。

```powershell
$VpsAlias = Read-Host '已验证的 VPS SSH 别名'
python -B node_ssh.py $VpsAlias
```

**可选的手机远程控制。** 默认关闭。需要时在私有配置顶层添加 `lan_api` 对象，设置 `listen` 为路由器 `br-lan` 的固定私网 IPv4 地址，设置 `secret` 为独立的随机密钥。手机连接主 LAN 后，在 sing-box 远程控制中填写 `http://<路由器 LAN 地址>:19091` 和相同密钥。更改 LAN 地址后需同步更新配置。

仅在完全可信的主 LAN 内，才可省略 `secret` 并显式设置 `"allow_unauthenticated": true`。两者互斥。此时可访问该端口的设备都能查看连接和操作代理，包括未纳入代理的终端。接口使用明文 HTTP，请勿向访客网络或公网开放。

**Hysteria2 证书固定。** 需要可信服务端证书的公钥 SPKI SHA-256 标准 Base64。以前的整证书指纹不能直接换成这个值。对已确认可信的证书，在 Linux 或 WSL 运行以下命令，避免旧版 PowerShell 对二进制管道转换编码。

```sh
openssl x509 -in certificate.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl enc -base64
```

本版实现按 [v1.14.12 TLS 字段](https://github.com/SagerNet/sing-box/blob/v1.14.12/option/tls.go) 固定公钥。不要用 insecure 代替校验。若节点需要额外认证、混淆或跳端口，当前模板不覆盖这些扩展参数，请先核对服务端。配置校验不会验证密码、指纹对应关系或远端握手。

## 3　离线构建

```powershell
python -B build.py pack --settings private.json
```

成功后终端打印本次 `dist/mudi-sb-pilot-随机值.tar.gz` 的路径和 SHA-256。每次构建生成新的本地 API 令牌，保留实际安装的那一份包供 selector.py 使用。包里含明文节点凭据，文件权限不能替代磁盘加密。private*.json、dist 和 .work 已列入本目录的忽略文件。

构建过程校验本地核心与规则哈希，反编译 [SagerNet GeoIP](https://github.com/SagerNet/sing-geoip/tree/rule-set)，合并 IPv4 和 IPv6 前缀并嵌入 nftables。DNS 使用 [SagerNet Geosite](https://github.com/SagerNet/sing-geosite/tree/rule-set)。两份数据各自固定提交，来源见锁文件。GeoIP 仅在内核层使用。开机不会在线拉取规则。更新时重新审核来源与哈希，重建整个包再做试点。

## 4　传输与预检

从此节开始会接触设备。仅在准备上线时执行。先确保没有旧代理、原厂 VPN 策略、额外流量卸载或其他使用相同标记的规则。检查实际 SSH 主机指纹，不要关闭主机校验。

在 Windows 设置本次实际包路径。上传到新建的私有目录，若目录已存在则先核对旧内容。

```powershell
$Router = Read-Host '路由器 SSH 目标，填写 root@地址或已验证的别名'
$bundle = (Resolve-Path -LiteralPath (Read-Host '本次生成的 tar.gz 路径')).Path
Get-FileHash -Algorithm SHA256 -LiteralPath $bundle
ssh $Router 'umask 077; mkdir /tmp/m7-stage'
if ($LASTEXITCODE -eq 0) {
    scp -O $bundle "${Router}:/tmp/m7-stage/bundle.tar.gz"
}
ssh $Router
```

以下在设备 SSH 会话中执行。确认可写空间和 /tmp 可用空间充足，建议各留 160 MiB 以上。先比对外层压缩包哈希，结果必须与电脑一致，再解包。

```sh
cd /tmp/m7-stage
df -h /tmp /overlay
sha256sum bundle.tar.gz
```

```sh
umask 077
tar -xzf bundle.tar.gz
cd mudi-sb
sh install.sh check
```

检查包括型号、构建号、iproute2、校验清单、ARM64 核心、网桥、fw4、端口、策略路由和 nft 事务预检。此时不接管流量。出现冲突应先查明原因，禁止清空系统规则或覆盖厂商文件。

## 5　暂存、试运行和确认

在刚才的目录执行安装。该操作只暂存文件和安装禁用状态的 init 脚本。

```sh
sh install.sh
cd /
/etc/mudi-sb/control trial
```

试运行启动后立即检查。**从 trial 启动计时 180 秒，未确认会尝试自动撤回并恢复原厂直连。** 回滚计时器属于本机进程，无法在整机死锁时提供保证。试运行期间没有开机启用，重启后需重新试运行。已启动的应用可能复用旧连接，请新建连接验证。

```sh
/etc/mudi-sb/control status
nft list counters table inet mudi_sb
nft list counters table inet mudi_lock
/etc/mudi-sb/control health
ip -4 rule show
ip -6 rule show
logread | grep -i mudi-sb | tail -n 20
```

LOCAL_READY 只证明本地监听、策略路由和 fw4 入口就绪。用试点终端访问本地管理页、国内网页和需代理的站点，检查双栈 DNS、TCP 与 UDP。确认非试点终端正常。握手或分流失败时不要确认。需要更多时间可重新试运行。

验证通过后执行以下命令，确认并启用开机启动。

```sh
/etc/mudi-sb/control confirm
/etc/init.d/mudi-sb enabled && echo enabled
```

暂存包和解包目录都含凭据。验收后删除自己上传的暂存副本，或在下次正常重启时由 tmpfs 清空。不要删除 /etc/mudi-sb 中的运行文件。

## 6　节点选择与观察

在路由器 SSH 会话中查看状态。最后一行会切换节点，按需执行，并将 `HY2-IPv6` 替换为配置中的实际标签。

```sh
/etc/mudi-sb/control status
/etc/mudi-sb/control health
/etc/mudi-sb/control select
/etc/mudi-sb/control select HY2-IPv6
```

`health` 另查选中线路的 HTTPS 延迟以及国内、境外 A 记录，缓存可能命中。客户端双栈、UDP、实际出口应单独验证。以下隧道方式适用于自行保存过私有包的安装。

选择器使用的 Clash API 只监听 `127.0.0.1:19090`，与可选的手机远程控制接口独立。Windows 另开一个窗口并保持 SSH 隧道运行。

```powershell
$Router = Read-Host '路由器 SSH 目标'
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19090:127.0.0.1:19090 $Router
```

在保存了 $bundle 的窗口查看和切换节点。仅在确认隧道成功后使用。

```powershell
python -B selector.py $bundle
python -B selector.py $bundle --choose AUTO
python -B selector.py $bundle --choose HY2-IPv6
(Get-Content -Raw -Encoding utf8 .\inspect.sh) -replace "`r", "" | ssh $Router 'tr -d "\r" | sh'
```

`LA02` 是控制脚本和选择器共用的内部组名，不限制服务器位置或供应商。手动选择组不含 DIRECT。AUTO 每 5 分钟测试一次 HTTPS，容差 80 ms，空闲超时 30 分钟。选线持久化到 state.db。切换优先保留已有连接。HTTP 探测可用不代表 UDP 正常。

## 7　停机、恢复和卸载

| 操作 | 效果 |
| --- | --- |
| `/etc/mudi-sb/control refresh` | 原子重载私有表，重新核对双栈路由及 fw4。规则计数归零 |
| `/etc/init.d/mudi-sb restart` | 重启核心，保留接管保护 |
| `/etc/init.d/mudi-sb stop` | 停止核心和监控，保护规则保留。受管代理流量及受管普通 DNS 不可用 |
| `/etc/mudi-sb/control rollback` | 禁用自启，停止核心，撤回私有规则、精确路由和受管 include，保留安装文件 |
| `/etc/mudi-sb/control uninstall` | 回滚并删除本方案的安装文件、凭据和选择缓存 |

**rollback 会恢复公网直连。** 若流量不能直连，应先暂停受管终端联网。回滚后检查 fw4 仍在，`mudi_sb` 和 `mudi_lock`、优先级 100 的专用规则、表 19289 的 local 路由均已撤回。如果 fw4 无法重载，脚本仍会独立撤回路由和私有表。未完成时会返回失败，修复 fw4 后重复执行 rollback，检查入口和服务状态。已有 NAT 连接可能要到超时或重连后才更新。脚本不会清空全局 conntrack。

如果确认后需要从试点扩大到全 LAN，先保留旧包，将 clients 改为空数组并设置 bypass_clients。全 LAN 范围仅覆盖 `br-lan` 上未排除的终端。准备完成后执行以下命令。

```powershell
python -B build.py pack --settings private.json --all-lan
```

旧版本卸载后使用新暂存目录重复第 4、5 节。当前不提供无中断热升级。试点、升级、卸载期间均需保留独立管理通道。固件升级前先卸载并在新构建上重新核验。
