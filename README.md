# Mudi 7 sing-box

在 GL.iNet Mudi 7 上为主 LAN 提供 IPv4 和 IPv6 透明代理。当前实现由 **nftables 决定哪些连接需要代理**，由 **sing-box 处理代理出站和 DNS**。终端无需单独安装客户端。

[系统架构](#1-系统架构) · [准备配置](#2-在项目中准备私有配置) · [离线构建](#3-离线构建) · [传输与预检](#4-传输与预检) · [试运行](#5-暂存试运行和确认) · [节点与诊断](#6-节点选择与观察) · [恢复和卸载](#7-停机恢复和卸载)

| 环境 | 当前支持范围 |
| --- | --- |
| 路由器 | GL-E5800，原厂固件 `4.10.4`，构建号 `1109`，架构 `aarch64`。安装器核对这四项，已验证的内核为 `5.15.170-perf` |
| 运行组件 | 原厂 fw4、nftables、iproute2、procd 和随包安装的 sing-box `1.14.12` |
| 构建机 | Windows x64、Python 3.11 或以上版本。首次下载依赖后可离线构建，常规构建无需 ROM、pip 或 Go |

**首次部署先用一台非管理终端试点。** 保留独立的直连管理通道。安装、试运行和启用自启分三步完成。试运行超时会尝试撤回规则，恢复公网直连。

## 1 系统架构

### 一条连接经过哪些组件

路由器既是 LAN 网关，也是透明代理入口。下图展示受管终端新建连接时的主要路径。直连流量由原厂网络栈转发，代理流量通过策略路由送到本机，sing-box 再建立到节点的连接。两条路径都使用路由器当前可用的上联。

```mermaid
flowchart TD
    LAN["受管终端 · br-lan"] --> NFT["nftables · inet mudi_sb"]
    NFT -->|"TCP / UDP 53"| DNS["重定向到 sing-box DNS"]
    NFT -->|"直连目标"| FW["原厂 fw4 转发"]
    NFT -->|"代理目标"| TP["TPROXY 保留原目标"]
    TP --> RT["策略路由表 19289 → lo"]
    RT --> IN["sing-box · tp4 / tp6"]
    DNS -->|"本地域名或特殊名称"| LOCAL["本机解析或返回 NXDOMAIN"]
    DNS -->|"国内域名"| CN["直连 DoH"]
    DNS -->|"其他公网域名的 DoH"| SEL["LA02 选择器"]
    IN --> SEL
    SEL --> NODE["Hysteria2 或 VLESS + REALITY 节点"]
    FW --> DST["目标服务"]
    NODE --> DST
```

**全 LAN 模式下，所有未排除的主 LAN 终端都参与分流，直连规则仍然生效。** 试点包只匹配 `clients` 中的 MAC。整网包要求清空 `clients` 并显式传入 `--all-lan`。两种模式都跳过 `bypass_clients`。

分类入口限定为 `br-lan`。路由器自身发起的连接不会再次进入这条分类链，因此 sing-box 可以直接连接节点，避免代理回环。其他网桥以及手机通过自身蜂窝网络发出的流量也不受这套规则控制。

### 双栈分流与策略路由

[分类规则](router/policy.nft.in) 对受管终端的新连接按下表处理。已跟踪连接可复用连接标记，验证策略变化时应新建连接。

| 匹配顺序 | 条件 | 处理方式 |
| --- | --- | --- |
| 1 | TCP 或 UDP 目标端口 53 | 跳过业务分流，在 `dns` 链重定向。终端手动指定的普通 DNS 也在范围内 |
| 2 | 路由器本机地址、TCP 22、保留地址及 LAN 直连前缀 | 保留管理页、本地服务和直连路径。TCP 22 例外也适用于公网 SSH |
| 3 | `force_proxy` 或 `force_direct` 中的目标 CIDR | 按配置强制代理或直连。两组不可重叠 |
| 4 | TCP 或 UDP 853，以及已知解析器地址的 TCP 或 UDP 443 | 优先走代理，保留应用自己的加密 DNS 会话 |
| 5 | 目标 IP 命中 `cn4` 或 `cn6` | 由内核直接转发 |
| 6 | 其余公网 TCP 或 UDP | 交给 TPROXY。ICMP 不经过 sing-box，不能用 ping 判断代理出口 |

[构建器](build.py) 将 GeoIP 前缀写入 `cn4`、`cn6`。[控制脚本](router/control) 从 `br-lan` 的直连路由维护 `connected4`、`connected6`，让变化的 LAN 前缀也能直连。

| 内核或进程入口 | IPv4 | IPv6 | 用途 |
| --- | --- | --- | --- |
| TPROXY | `tp4` · `12345` | `tp6` · `12346` | 透明接收 TCP 和 UDP，保留原始目标地址和端口 |
| DNS 重定向 | `dns4` · `1053` | `dns6` · `1054` | `direct` 入站匹配 `hijack-dns` 后交给内部 DNS 模块 |
| 策略路由 | 优先级 `100` | 优先级 `100` | 限定 `iif br-lan` 和 `fwmark 0x40000000/0x40000000`，查表 `19289`，通过 `local default dev lo` 本地投递 |

对已跟踪的连接，`ct mark` 用 `0x60000000` 掩码区分直连 `0x20000000` 和代理 `0x40000000`。策略路由检查当前数据包的 `meta mark`。预检会检查标记占用、同优先级路由规则、其他 TPROXY 规则和 flow offload 冲突。

### 高通平台的 IPv6 处理

针对高通 SDX 平台上 IPv6 连接可能在握手后被加速路径接管的问题，规则对代理方向和透明回包分别处理。项目没有全局关闭 IPA，也不保证每一条直连流量都能获得硬件加速。

- **终端发往公网。** `before_ct` 在 PREROUTING 优先级 `-301` 先选出需代理的 IPv6 包，设置包标记并执行 `notrack`。`classify` 在 `-140` 识别这些包，直接送入 `intercept`。
- **透明回包发往终端。** `reply6` 在 OUTPUT 优先级 `-301` 对从 `br-lan` 发出、源地址既非本机也不在 `local6` 的 IPv6 TCP 和 UDP 包执行 `notrack`，避免反向连接被学习。
- **保留连接跟踪。** IPv4、常规 IPv6 直连和普通 DNS 重定向继续使用连接跟踪。不要把 `notrack` 扩大到 DNS 的 NAT 路径。

### DNS 和业务出口

[DNS 配置](config.py) 按查询名称选上游，业务连接按目标 IP 选出口。例如，一个域名使用国内 DoH 解析，但返回的地址未命中直连集合，后续 HTTPS 连接仍会经过代理。

| DNS 请求按顺序匹配 | 处理位置 |
| --- | --- |
| 单标签名称、`.local`、`.home.arpa` 和规则列出的特殊反向区域等 | 在 sing-box 内直接返回 `NXDOMAIN` |
| `.lan`、`console.gl-inet.com` 和指定私网反向区域 | `local` → 路由器原有解析服务 `127.0.0.1:53` |
| 命中 `geosite-cn.srs` | `cn` → `223.5.5.5`，TLS 主机名 `dns.alidns.com`，直连 DoH |
| 其余查询 | `global` → 经 `LA02` 访问 `1.1.1.1`，TLS 主机名 `cloudflare-dns.com`，代理 DoH |

DNS 缓存容量为 `8192`，超时为 `5s`。节点使用公网 IP 建连，TLS 主机名单独配置，避免连接节点前依赖代理 DNS。当前配置不做协议嗅探或 DNS 反向映射。**未列入解析器集合的自定义 DoH** 会按普通 HTTPS 分流，不能据此保证应用的全部 DNS 都经代理。

### 节点、资源与管理接口

`route.final` 指向选择器 `LA02`。它只包含已配置的节点和 `AUTO`，组名不限定服务商或地区。普通直连流量在内核完成分流。`DIRECT` 不在选择器中，上游故障时不会自动切换到公网直连。

- **节点。** 示例分别提供 IPv4 和 IPv6 的 Hysteria2 与 VLESS + REALITY。前者使用 SPKI 固定和 BBR standard，后者使用 Vision、XUDP 和 uTLS。入口地址族和节点地址族独立选择。
- **选线。** `AUTO` 用 HTTPS 探测节点，间隔 5 分钟，容差 80 ms，空闲超时 30 分钟。手动选线保存在 `state.db`，切换时不主动中断已有连接。HTTPS 探测不能证明 UDP 可用。
- **资源。** 每个 TPROXY 入站的 UDP 映射按地址和端口区分，`udp_nat_max=4096`，`udp_timeout=120s`。procd 为核心设置 `nofile=32768`、`GOMEMLIMIT=256MiB` 和 `GOGC=100`。Go 内存目标不等于进程常驻内存上限。

| 管理入口 | 谁可以使用 | 访问方式 |
| --- | --- | --- |
| Clash API · `127.0.0.1:19090` | 路由器上的 `control` 或通过 SSH 隧道连接的 `selector.py` | 构建时随机生成令牌，选择器从对应安装包读取 |
| 原生 API · `br-lan` 私网 IPv4 的 `19091` | 主 LAN 上可访问该端口的 sing-box 客户端 | `lan_api` 默认关闭。启用时使用独立密钥，或明确允许免密。终端代理范围不限制管理权限 |

### 自启、监控和故障恢复

[安装脚本](router/install.sh) 写入 `/etc/mudi-sb/` 和 `/etc/init.d/mudi-sb`，初始状态为禁用。[procd 服务](router/service) 启动时先用 `arm` 尝试建立保护，再分别管理核心与监控进程。确认后开机入口为 `S12mudi-sb`，早于目标固件的 `S13network`，因此启动逻辑允许网桥和 fw4 稍后就绪。

```mermaid
flowchart TD
    STAGE["安装完成 · 未启用"] -->|"trial"| TEST["试运行 · 180 秒"]
    TEST -->|"检查通过并 confirm"| ON["运行中 · 已启用自启"]
    TEST -->|"超时未确认或启动检查失败"| RB["尝试 rollback"]
    ON -->|"主动 rollback"| RB
    RB -->|"确认已撤回"| OFF["原厂直连 · 保留安装文件"]
    ON -->|"重启设备"| BOOT["procd 启动服务"]
    BOOT --> CORE["core · prime 就绪后启动 sing-box"]
    BOOT --> MON["monitor · 核对规则和路由"]
```

- **核心启动。** `launch` 在 `prime` 校验双栈本地投递和 fw4 入口后才运行 sing-box。未就绪时每隔 4 秒重试。procd 为 `core` 和 `monitor` 分别配置了进程退出后的重启策略。
- **运行时修复。** `watch` 每隔 15 秒检查一次，通常执行轻量检查 `tick`，每四轮执行一次包含集合元素的完整检查 `deep`。接口事件也会触发 `tick`。脚本按需修复规则、前缀、策略路由和 fw4 入口。`/var/run/mudi-sb/` 保存运行锁、规则摘要和试运行标记，重启会清空这些临时状态。
- **防止意外直连。** `inet mudi_sb` 和 `inet mudi_lock` 在同一 nft 事务中加载。后者单独检查 INPUT 和 FORWARD，拦截绕过 DNS 重定向、误入转发路径的代理包和不符合直连条件的受管流量。[fw4 入口](router/input.nft) 仅为带标记的透明套接字和从 53 重定向的 DNS 添加放行规则。

**保护的前提是规则仍在。** 停止服务会保留规则，代理监听消失时相关连接会失败。已确认的服务不会因节点不可达自动回滚。主动回滚及试运行超时回滚会尝试移除保护，成功后允许直连。若外部工具清空整个规则集，监控修复前可能出现保护空窗。

### 源码与构建产物

构建机读取 `private.json`，生成含节点凭据的 `config.json` 和内嵌 GeoIP 前缀的 `policy.nft`。正式包还包含 ARM64 核心、`geosite-cn.srs`、服务脚本和安装所需文件。`SHA256SUMS` 覆盖包内其他文件。运行时的 `state.db` 由设备创建，不进入源码仓库。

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
| [inspect.sh](inspect.sh) | 调用 `control status` 并采集规则计数、默认接口、内存和电池读数，不主动访问上游 |
| [tests/](tests/) | 离线单元测试、隔离网络测试和实机探测脚本 |

使用官方 [sing-box v1.14.12](https://github.com/SagerNet/sing-box/releases/tag/v1.14.12)。路由器使用静态链接的 `linux-arm64-musl` 文件。常规 ARM64 压缩包中的程序需要 glibc 加载器，原厂镜像仅有 musl。随附 [sing-box 上游许可](assets/LICENSE)。本地校验工具为同版 Windows x64 核心。

## 2 在项目中准备私有配置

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

## 3 离线构建

```powershell
python -B build.py pack --settings private.json
```

成功后终端打印本次 `dist/mudi-sb-pilot-随机值.tar.gz` 的路径和 SHA-256。每次构建生成新的本地 API 令牌，保留实际安装的那一份包供 selector.py 使用。包里含明文节点凭据，文件权限不能替代磁盘加密。private*.json、dist 和 .work 已列入本目录的忽略文件。

构建过程校验本地核心与规则哈希，反编译 [SagerNet GeoIP](https://github.com/SagerNet/sing-geoip/tree/rule-set)，合并 IPv4 和 IPv6 前缀并嵌入 nftables。DNS 使用 [SagerNet Geosite](https://github.com/SagerNet/sing-geosite/tree/rule-set)。两份数据各自固定提交，来源见锁文件。GeoIP 仅在内核层使用。开机不会在线拉取规则。更新时重新审核来源与哈希，重建整个包再做试点。

## 4 传输与预检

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

检查包括型号、构建号、iproute2、校验清单、ARM64 核心、网桥、fw4、端口、策略路由和 nft 事务预检。此时不接管流量。启用手机远程控制时，另行核对 LAN 地址和 `19091` 端口，预检未覆盖此端口。已有实例会触发冲突检查，运行中的设备请使用第 6 节的诊断方法。发现冲突时不要清空系统规则或覆盖厂商文件。

## 5 暂存、试运行和确认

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

`LOCAL_READY` 只证明本地监听、策略路由和 fw4 入口等检查通过。用试点终端访问管理页、国内网页和需代理的站点，检查双栈 DNS、TCP 与 UDP，确认非试点终端正常。握手或分流失败时不要确认。试运行超时后，先确认回滚成功再重新试运行。

验证通过后执行以下命令，确认并启用开机启动。

```sh
/etc/mudi-sb/control confirm
/etc/init.d/mudi-sb enabled && echo enabled
```

暂存包和解包目录都含凭据。验收后删除自己上传的暂存副本，或在下次正常重启时由 tmpfs 清空。不要删除 /etc/mudi-sb 中的运行文件。

## 6 节点选择与观察

### 判断流量走了哪条路径

在路由器 SSH 会话中执行 `status` 查看本地状态和计数器，执行不带参数的 `select` 查看当前选项。`status` 会取得网络锁，检查规则摘要、LAN 前缀、双栈路由、fw4 入口和核心监听。手机远程控制端口 `19091` 需要单独验证。

```sh
/etc/mudi-sb/control status
/etc/mudi-sb/control select
```

在受管终端新建连接前后各看一次计数。计数器由所有受管终端共用，规则重载会重置计数。

| 表与计数器 | 增量说明 | 需要进一步确认 |
| --- | --- | --- |
| `mudi_sb` · `tp4`、`tp6` | 对应地址族的包匹配了透明套接字 | 从终端核对实际出口和应用请求是否成功 |
| `mudi_sb` · `direct_cn` | 新分类的流量命中国内地址集合 | 此数不含所有直连流量，例如显式强制直连 |
| `mudi_sb` · `dns4`、`dns6` | 普通 DNS 命中 NAT 重定向 | 计数按入口地址族区分，不能据此判断 A 或 AAAA、上游选择或解析成功率 |
| `mudi_sb` · `no_socket` | TPROXY 没有找到匹配的透明套接字，已丢包 | 核对核心进程和对应地址族的 TCP、UDP 监听 |
| `mudi_lock` · `no_route` | 带代理标记的包进入转发链，已被拦截 | 核对优先级 `100` 的规则和路由表 `19289` |
| `mudi_lock` · `denied` | 保护规则拒绝了访问或转发 | 对照 `protect` 与 `guard` 两条链检查端口、DNS 和直连标记 |

`/etc/mudi-sb/control health` 会主动测试选中线路的 HTTPS 延迟，并通过 `127.0.0.1:1053` 查询国内和境外域名的 A 记录。缓存可能命中。仍需从受管终端分别验证 IPv6、UDP 和实际出口。

### 切换节点

仅在需要切换时执行以下命令。将 `HY2-IPv6` 替换为已配置的标签，或使用 `AUTO`。

```sh
/etc/mudi-sb/control select HY2-IPv6
```

选择器使用的 Clash API 只监听 `127.0.0.1:19090`，与可选的手机远程控制接口独立。Windows 另开一个窗口并保持 SSH 隧道运行。

```powershell
$Router = Read-Host '路由器 SSH 目标'
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19090:127.0.0.1:19090 $Router
```

在保存了 `$bundle` 的窗口查看节点。仅在确认隧道成功后使用。带 `--choose` 的命令会改变选线，按需选择其中一条。

```powershell
python -B selector.py $bundle
python -B selector.py $bundle --choose AUTO
python -B selector.py $bundle --choose HY2-IPv6
```

需要查看内存、文件描述符、UDP 错误和电池读数时，可在 PowerShell 运行以下命令。采样只需要 SSH 连接。

```powershell
(Get-Content -Raw -Encoding utf8 .\inspect.sh) -replace "`r", "" | ssh $Router 'tr -d "\r" | sh'
```

## 7 停机、恢复和卸载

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
