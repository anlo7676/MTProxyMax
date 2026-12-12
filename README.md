<div align="center">

# MTProxyMax

**功能完整的 Telegram MTProto 代理管理器**

当前版本：**1.4.2-LTS**；固定引擎版本：**telemt 3.5.17**。

基于 **telemt 3.x Rust 引擎**，提供交互式终端界面、完整命令行工具、Telegram 机器人、多用户访问控制、流量监控、代理链、自动更新和企业级运维能力。

[快速安装](#快速安装) · [功能概览](#功能概览) · [命令参考](#命令参考) · [Telegram 机器人](#telegram-机器人) · [故障排查](#故障排查)

</div>

![MTProxyMax 主菜单](main.png)

## 快速安装

### 一键安装

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/anlo7676/MTProxyMax/main/install.sh)"
```

安装向导会引导你完成端口、伪装域名、首个用户密钥以及可选 Telegram 机器人的配置。

### 手动安装

```bash
curl -fsSL https://raw.githubusercontent.com/anlo7676/MTProxyMax/main/mtproxymax.sh -o mtproxymax
chmod +x mtproxymax
sudo ./mtproxymax install
```

安装完成后运行交互式菜单或查看帮助：

```bash
sudo mtproxymax
mtproxymax help
```

## 为什么选择 MTProxyMax

普通 MTProto 工具通常只负责启动代理并生成链接。MTProxyMax 在此基础上提供完整的管理层：

- 基于 telemt 3.x 的高性能异步 Rust 引擎。
- FakeTLS 流量伪装、抗 DPI、主动探测防御和紧急锁定。
- 为每位用户创建独立密钥，可单独禁用、轮换和撤销。
- 支持连接数、唯一 IP 数、流量配额和到期时间限制。
- 实时流量统计、Prometheus 指标和用户级用量追踪。
- 通过 Telegram 机器人远程管理并提供用户自助服务。
- 支持 SOCKS5、HTTP、MTProto、WARP、V2Ray 和 Xray 等上游代理链。
- 支持地理位置屏蔽、IP 封禁、维护模式和防火墙管理。
- 支持主从复制、配置同步、备份、迁移和自动恢复。
- 同时提供交互式终端菜单和适合自动化的完整 CLI。

## 系统要求

- Linux 服务器，推荐 Ubuntu 20.04+、Debian 11+、Rocky Linux 9+ 或同类发行版。
- Bash 4.2 或更高版本。
- root 权限。
- 至少 512 MB 内存；从源码构建时建议 2 GB 以上。
- Docker，安装程序可自动安装。
- 一个可从公网访问的 TCP 端口。
- 用于 FakeTLS 的可访问 HTTPS 域名。

支持 `amd64`、`arm64` 以及 Docker 镜像覆盖的其他架构。

Telegram 机器人与代理开机自启支持 systemd 和 Alpine Linux 的 OpenRC。运行 `mtproxymax telegram status` 可检查机器人服务是否真正启动。

容器环境会结合 LXCFS 和 cgroup 限制识别可用内存。可通过以下命令管理 Docker 容器的 CPU 和内存限制：

```bash
mtproxymax resources status
sudo mtproxymax resources set 1.5 512m
sudo mtproxymax resources set none none
sudo mtproxymax resources clear
```

`none` 表示取消对应限制。代理运行时，修改限制需要确认并重启。

## 功能概览

### FakeTLS 与抗 DPI

MTProxyMax 使用以 `ee` 开头的 FakeTLS 密钥，将 MTProto 流量伪装为正常 TLS 流量。可配置域名池、TLS 记录填充轮换、TCP MSS 钳制、反向代理掩护和主动探测蜜罐。

```bash
mtproxymax status
mtproxymax domain set cloudflare.com
mtproxymax cover-test
mtproxymax dpi-scan
mtproxymax dpi-score
mtproxymax anti-dpi-shield on
mtproxymax cover-shield on
```

紧急情况下可以启用锁定模式：

```bash
mtproxymax lockdown on
mtproxymax lockdown status
mtproxymax lockdown off
```

锁定模式会启用 SYN 防护、强化连接跟踪设置、应用 MSS 钳制，并通过已配置的 Telegram 机器人发送警报。

### 多用户密钥管理

每位用户都可以拥有独立密钥和连接链接。删除、禁用或轮换某个用户不会影响其他用户。

```bash
mtproxymax secret add alice
mtproxymax secret add bob
mtproxymax secret list
mtproxymax secret link alice
mtproxymax secret info alice
mtproxymax secret disable alice
mtproxymax secret enable alice
mtproxymax secret rotate alice
mtproxymax secret remove alice
```

批量管理、搜索和软删除：

```bash
mtproxymax secret add-batch alice bob carol
mtproxymax secret remove-batch alice bob
mtproxymax secret search team
mtproxymax secret sort traffic
mtproxymax secret top 10 traffic
mtproxymax secret export > users.csv
mtproxymax secret import users.csv
mtproxymax secret archive alice
mtproxymax secret archived
mtproxymax secret unarchive alice
```

### 用户限制与配额

可以分别设置最大 TCP 连接数、唯一 IP 数、流量配额和到期日期：

```bash
mtproxymax secret setlimits alice 15 5 10G 2026-12-31
mtproxymax secret limits alice
mtproxymax secret reset-traffic alice
mtproxymax secret extend alice 30
```

每个 Telegram 客户端通常会建立约 3 个 TCP 连接。限制设备数量时应预留余量，例如 `conns 15` 大约适合 5 台设备。移动网络可能短时间切换 IP，同一 Wi-Fi 下的多台设备也可能共享同一公网 IP，因此 IP 限制更适合作为辅助措施。

通过 `mtproxymax onboard alice` 开通有配额的账户时，脚本会把开通日设为每月重置日，从次月开始重置。遇到没有该日期的月份，重置日为当月最后一天。也可以手动修改或关闭自动重置。

```bash
mtproxymax secret quota-reset alice 1
mtproxymax secret quota-reset alice off
```

月度重置只会自动恢复因个人配额耗尽而停用、且仍在有效期内的账户。手动停用、因配额池耗尽停用或旧版本未记录停用原因的账户，需要管理员确认后再启用。代理会保留最后一个启用的密钥，建议单独保留一个管理用密钥。

账户改名时，流量记录、重置日、标签、共享配额池成员关系和已核销兑换码会随之迁移。归档后再使用同名标签创建新账户，新账户不会继承这些记录。恢复归档前应先确认同名账户已移走。

停用账户前会先结算流量。移除、批量移除和归档操作必须保留至少一个启用的密钥。使用 `--no-restart` 延迟移除时，旧连接在配置切换前仍可能产生流量。这段流量计入服务器总量，同名新账户从配置生效后开始计费。

已存在的账户兑换新码后，个人流量从零开始计算。因个人配额耗尽或到期而被系统停用的账户可以通过新码恢复。手动停用、共享池停用或无法确认停用原因的账户会拒绝兑换，兑换码仍然可用。重复提交同一已核销的兑换码不会再次清零。

如果其他成员的用量已达到共享池上限，即使个人配额清零，账户也无法使用。此时系统会拒绝兑换并保留兑换码。

普通兑换不会重建已删除或已归档的账户。管理员核实旧版兑换中断且原账户缺失后，可在服务器上执行 `mtproxymax voucher repair <code> <label>`，标签必须与原核销记录一致。

### 流量与实时监控

```bash
mtproxymax traffic
mtproxymax traffic live
mtproxymax connections
mtproxymax metrics
mtproxymax metrics live 5
mtproxymax live-diag
```

流量统计包含主实例和已启用的独立副实例。各实例分别记录计数器，暂时离线的实例保留上次采样值。清零时如果无法取得任一已启用实例的指标，操作会中止。重载失败时，脚本会尝试恢复清零前的累计值、采样记录和待处理指令。

用户流量重置与服务器总流量重置相互独立。

```bash
mtproxymax secret reset-traffic alice
mtproxymax traffic reset-global  # 仅清零服务器累计流量
mtproxymax traffic reset-users   # 清零全部用户的流量
mtproxymax traffic reset-all     # 同时清零服务器和用户流量
```

**升级提示**：`mtproxymax secret reset-traffic all` 仅清零名为 `all` 的账户。若没有该账户，命令会报错。旧版批量清零脚本请改用 `mtproxymax traffic reset-users`。

### Telegram 机器人

安装或更新时，systemd 和 OpenRC 会启用 `mtproxymax-telegram` 后台服务。未配置机器人、禁用机器人或移除机器人凭据后，服务仍会采集流量并执行配额检查、到期处理和定期维护。请保留该服务运行。

通过向导启用或重新配置机器人：

```bash
mtproxymax telegram setup
mtproxymax telegram status
mtproxymax telegram test
mtproxymax telegram sync-commands  # 重新注册分角色命令菜单
mtproxymax telegram history status # 查看流量历史的采样范围
mtproxymax telegram disable
```

配置完成后，在 Telegram 中向机器人发送 `/start`（也可发送 `/menu`），消息下方会直接显示中文内联按钮菜单；输入框旁的 Telegram 原生命令菜单也会自动注册。公开用户可点击查询状态、兑换码和联系支持；管理员可通过分级菜单完成状态检查、密钥管理、流量查看、安全控制、重启和更新等操作。需要标签或参数时，机器人会逐步提示输入，无需记忆命令。管理员还可点击「交互面板」查看用户明细、流量趋势和限额模板。原有命令仍然保留，便于自动化和高级使用。

公开自助命令：

| 命令 | 说明 |
|---|---|
| `/start` | 显示自助服务入口 |
| `/my_status <label>` | 查询账户状态、配额和到期时间 |
| `/redeem <code>` | 将礼品码兑换到当前聊天绑定的账户 |
| `/voucher <code>` | `/redeem` 的别名 |
| `/support <message>` | 向管理员提交支持工单 |

管理员命令：

| 命令 | 说明 |
|---|---|
| `/mp_status` | 查看代理状态 |
| `/mp_secrets` | 列出密钥 |
| `/mp_link` | 获取代理链接和二维码 |
| `/mp_add <label>` | 添加密钥 |
| `/mp_remove <label>` | 移除密钥 |
| `/mp_rotate <label>` | 轮换密钥 |
| `/mp_enable <label>` | 启用密钥 |
| `/mp_disable <label>` | 禁用密钥 |
| `/mp_limits` | 查看用户限制 |
| `/mp_setlimit ...` | 设置用户限制 |
| `/mp_upstreams` | 列出上游代理 |
| `/mp_traffic` | 查看流量报告 |
| `/mp_health` | 执行健康检查 |
| `/mp_lockdown [on|off]` | 控制紧急锁定 |
| `/mp_digest` | 查看系统摘要 |
| `/mp_broadcast <msg>` | 向用户发送广播 |
| `/mp_restart` | 重启代理 |
| `/mp_update` | 检查更新 |
| `/mp_help` | 显示帮助 |

管理角色：

```bash
mtproxymax admin add <chat_id> superadmin
mtproxymax admin add <chat_id> reseller
mtproxymax admin remove <chat_id>
mtproxymax admin list
```

### 代理链与上游路由

可以将发往 Telegram 数据中心的流量转发到 SOCKS5、HTTP、MTProto 或网络接口上游，以绕过数据中心封锁或实现多出口负载分配。

```bash
mtproxymax upstream add warp socks5 127.0.0.1:40000
mtproxymax upstream add backup socks5 203.0.113.10:1080
mtproxymax upstream list
mtproxymax upstream test warp
mtproxymax upstream disable warp
mtproxymax upstream enable warp
mtproxymax upstream remove warp
```

上游地址支持主机名。使用 SOCKS5 主机名解析时，引擎会通过代理完成远程 DNS 解析。

### 地理位置屏蔽与 IP 封禁

```bash
mtproxymax geoblock add CN
mtproxymax geoblock remove CN
mtproxymax geoblock list
mtproxymax geoblock mode blacklist
mtproxymax geoblock mode whitelist
mtproxymax ban add 203.0.113.5
mtproxymax ban remove 203.0.113.5
mtproxymax ban list
```

地理位置规则依赖主机的 `iptables`、`nftables` 和 IP 集合能力。云服务器还需要在服务商安全组中放行代理端口。

### 带宽整形与速度限制

在 **[2] 密钥管理 → [v] 单密钥限速** 选择编号或标签，输入整数 Mbps（`0–10000`），按 `y` 确认。每个 IP 的上传、下载分别计速，`0` 取消该密钥的限速，仍受全局 QoS 和 HTB 规则约束。编号和标签相同时，输入 `=2` 指定标签 `2`。也可以从「QoS 带宽与配额管理」的 **[6]** 进入。

在 **[2] 密钥管理 → [5] 密钥套餐** 可分别修改限速、配额、到期时间、月度重置和连接限制。选中密钥后按 `m`，输入 `500G`，核对后按 `s` 和 `y`，即可取消该密钥限速、设置 500 GiB 总配额并在一个月后到期。到期日取服务器当地时间下月同日，遇短月取月末。此单月套餐关闭月度重置，保留已用流量和连接限制，避免跨月时额外发放一次配额。需要长期按月续额时，可单独设置重置日及到期时间。

命令行用法如下。

```bash
mtproxymax secret speed           # 查看全部密钥的配置
mtproxymax secret speed alice     # 查看单个密钥
mtproxymax secret speed alice 5   # 每个 IP 上行、下行各 5 Mbps
mtproxymax secret speed bob 20
mtproxymax secret speed alice 0   # 取消 alice 的单 IP 限速
```

同一密钥下，同一来源 IP 的所有连接共享速率。两个不同 IP 使用 alice 时各有 5 Mbps，同一 IP 同时使用 bob 时，bob 另有 20 Mbps。计量对象是引擎转发的数据，短时突发和网络协议开销会影响网卡瞬时读数。共享公网出口的设备会被视作同一个 IP。经负载均衡转发时，需确保引擎能从可信上游获取客户端地址。

首次设置或从旧版增强引擎升级时，脚本会准备并预检带有 `-ipqos2` 标识的 Telemt 增强镜像，运行中的容器会短暂重启。预构建镜像不可用时，脚本会校验补丁并在本机通过 Docker 编译，需要额外的时间、内存和磁盘空间。预检通过后才会停止旧容器，新引擎确认监听代理端口并返回本次配置编号和限速表后才会删除旧容器。切换失败时脚本会尝试恢复原配置和容器。后续修改通过热重载生效，每次都核对新的配置编号和限速表。取消全部规则后保留增强引擎。代理停止时仅保存配置，下次启动时生效。

如果无法确认容器状态或配置挂载归属，脚本会中止变更。运行中的代理缺少原配置时，请先恢复配置或重启代理。回滚未完成时，脚本会报告保留的备份路径，请检查容器状态后再重试。恢复配置时若限速表引用了不存在的密钥，请先修正备份。已有的残留规则可用 `mtproxymax secret speed 标签 0` 清除。

配置保存在 `/opt/mtproxymax/secret_ip_limits.conf`，随配置快照、配置方案和整机备份一起保存。新增密钥时会拒绝已使用的密钥值，批量导入时会跳过重复项。支持单实例、转发到同一实例的端口池和端口跳跃。独立副实例与此功能互斥，多台服务器分别计速。如导入后存在冲突，可逐个执行 `mtproxymax secret speed 标签 0` 清除规则，然后重启代理。恢复包含密钥库的完整快照或配置方案时，缺少限速文件表示不限速，缺少实例列表表示只运行主实例。已配置的全局单 IP 规则或 HTB 规则仍会叠加，设置密钥限速不会自动关闭这些规则。

恢复快照会整体替换归档中包含的配置方案和 SSL 目录，目录内只存在于本机的文件不会保留。恢复前请先备份需要保留的本机配置。切换时脚本会检查每个目标实例的监听端口，增强引擎还会逐个核对配置回执。任一实例出错时，脚本会尝试恢复原配置和先前运行的实例。

切换配置方案或恢复配置快照时，只有标签、密钥值和创建时间都匹配的账户才保留本机个人流量及停用、重置记录。请先做完整备份，方便找回被替换账户的历史用量。

原有的全局单 IP 规则和按端口或全局生效的 HTB 规则可单独管理。

```bash
mtproxymax qos set 20
mtproxymax qos status
mtproxymax qos off
mtproxymax speed-limit set 443 10000 10000
mtproxymax speed-limit list
mtproxymax speed-limit remove 443
```

`speed-limit set` 的后两个参数分别是下载和上传速率，单位为 kbps。下载通过 HTB 整形，上传通过入口流量监管限制，超出速率的包会被丢弃。全局规则覆盖默认网卡，端口规则按 TCP 端口匹配。请确认已安装 `tc`，且网卡支持相应队列和过滤器。脚本会保留无法确认归属的现有队列，包括旧版创建但没有归属记录的队列。发生冲突时会中止安装，请先检查现有队列。

配置优惠时段后，后台采样和代理停止前的流量保存都会暂停扣减用户配额。服务器总流量仍会累计。

### 备份、恢复与迁移

```bash
mtproxymax backup
mtproxymax backup list
mtproxymax restore /opt/mtproxymax/backups/backup.tar.gz
mtproxymax backup --encrypted
mtproxymax restore --encrypted /path/to/backup.enc
```

自动命名的备份在同一秒内生成时会追加序号。普通备份和迁移包包含密钥单 IP 限速、模板、调优参数、配额重置记录和归档账户的关联数据。新归档内的 `SHA256SUMS` 用于检查文件是否损坏，无法证明来源可信。仍可恢复没有校验清单的旧归档，请只导入来自可信来源的文件。

普通恢复会先校验归档并备份当前配置。备份失败时会中止恢复，写入失败时会尝试回滚。恢复成功后请执行 `mtproxymax restart`。加密备份解密后按迁移流程导入，自动应用配置。恢复时，归档包含的配置方案、SSL、集群数据和流量统计目录会整体替换本机对应目录。

含校验清单、密钥库和主设置的完整备份会替换备份范围内的配置文件。归档缺少的附加管理员、云备份目标、HTB 规则、标签、账户归档、兑换码和共享配额池等配置将从本机移除。完整配置方案也按此规则替换其管理的文件。如果完整备份没有流量统计目录，恢复后将使用空的流量记录。请保留恢复前自动创建的备份。

恢复完整备份或包含流量统计的旧备份后，脚本会保留累计值，暂停采样和配额检查，直到新容器启动并通过检查。若重启失败，请排除故障后再次执行 `mtproxymax restart`。恢复前会检查密钥记录、重复标签，以及密钥限速与独立副实例是否冲突。覆盖保存配置方案时，已删除的模板、调优参数和配额重置文件也会从方案中移除。

服务器迁移：

```bash
# 在旧服务器上
mtproxymax migrate export

# 将归档复制到新服务器后执行
mtproxymax migrate import /path/to/mtproxymax-migration.tar.gz
```

`mtproxymax evacuate` 会在安装目录的 `evacuation/` 下生成未加密的应急配置包，包含密钥。请妥善保管，传输完成后及时清理本地和接收端的临时副本。

异地云备份：

```bash
mtproxymax backup-cloud toggle
mtproxymax backup-cloud push
mtproxymax backup-cloud status
mtproxymax backup-cloud off
```

支持将备份发送到 Telegram 管理员聊天，也可以通过 `rclone`、AWS S3 CLI 或 `s3cmd` 上传到对象存储。

Telegram 云备份未指定目标时使用已配置的管理员聊天 ID。rclone 和 S3 需要显式指定目标路径。自动云备份在上传成功后才记录完成时间。上传失败时保留本地归档，当天的后续维护任务会重试上传同一份归档。

### 主从复制与高可用

集群汇总只计入本机和当前启用的从节点。超过 10 分钟未更新的节点会显示为过期，其流量和连接数不计入汇总。建议先更新从节点，再更新主节点，以支持新的本机指标采集命令 `fleet collect-local`。

```bash
mtproxymax replication setup
mtproxymax replication add <host> [port] [label]
mtproxymax replication list
mtproxymax replication test
mtproxymax replication sync
mtproxymax replication status
mtproxymax replication logs
```

主节点通过 SSH/rsync 同步清单中的密钥、标签、配额、实例和策略文件。从节点保留本机 `settings.conf`、管理员、云备份、脚本、引擎生成的配置和临时恢复目录。自定义排除项仍然生效。启用变更后重启时，删除限速配置也会触发重启。远端重启失败会标记为 `error`，下次同步会重试。请先配置基于密钥的 SSH 登录，并限制同步账户的权限。

集群指标按主机地址和 SSH 端口分别缓存。显示标签可以重复，旧版按标签保存的缓存不会计入汇总，升级后首次成功采集即可更新。

### 性能与自愈

```bash
mtproxymax tcp-boost on
mtproxymax tcp-clean on
mtproxymax socket-boost on
mtproxymax tcp-fastpath on
mtproxymax ram-tune on
mtproxymax cpu-tune on
mtproxymax auto-heal on
mtproxymax heal-now
```

这些功能可能修改内核参数、队列和网卡设置。启用后建议运行 `mtproxymax verify` 和 `mtproxymax doctor`。

Middle-End 多路复用已默认启用。如果指标显示活跃上游连接持续达到容量上限，同时日志出现 `DC writer floor is below required level`，可按资源余量提高每个逻辑 CPU 的连接上限（管理器接受 1–999）：

```bash
mtproxymax tune set me_adaptive_floor_max_active_writers_per_core 96
mtproxymax tune get me_adaptive_floor_max_active_writers_per_core
```

该设置会持久保存；`tune set` 在代理运行时会要求确认并重启。引擎还会根据连接组目标和全局限制计算实际容量，因此设置 96 不表示始终建立 96 条连接。应对照观察 DC 连接不足、重连和会话切换情况，不能仅凭连接数判断测速延迟改善。

### 维护模式

```bash
mtproxymax maintenance on
mtproxymax maintenance status
mtproxymax maintenance off
```

维护模式可临时阻止新连接，便于执行升级、迁移或网络调整。

## 命令参考

### 服务管理

```bash
mtproxymax install
mtproxymax start
mtproxymax stop
mtproxymax restart
mtproxymax status
mtproxymax logs
mtproxymax update
mtproxymax uninstall
```

### 密钥管理

```bash
mtproxymax secret add <label> [secret]
mtproxymax secret remove <label>
mtproxymax secret list
mtproxymax secret link <label>
mtproxymax secret rotate <label>
mtproxymax secret enable <label>
mtproxymax secret disable <label>
mtproxymax secret setlimits <label> <conns> <ips> <quota> [expires]
mtproxymax secret limits <label>
mtproxymax secret note <label> [text]
mtproxymax secret adtag <label> <tag|clear>
mtproxymax secret reset-traffic <label>
mtproxymax secret rename <old-label> <new-label>
mtproxymax secret clone <source-label> <new-label>
mtproxymax secret extend <label> <days>
mtproxymax secret bulk-extend <days>
mtproxymax secret disable-expired
mtproxymax secret archive <label>
mtproxymax secret unarchive <label>
mtproxymax secret archived
mtproxymax secret search <query>
mtproxymax secret top [count] [traffic|connections]
mtproxymax secret export
mtproxymax secret import <file>
```

### 网络、安全与诊断

```bash
mtproxymax doctor
mtproxymax verify
mtproxymax health
mtproxymax ping-dc
mtproxymax net-grade
mtproxymax speedtest
mtproxymax port-check
mtproxymax cover-test
mtproxymax dpi-scan
mtproxymax dpi-score
mtproxymax live-diag
mtproxymax audit
```

### 配置与资料

```bash
mtproxymax config
mtproxymax info
mtproxymax server-info
mtproxymax changelog
mtproxymax profile save <name>
mtproxymax profile load <name>
mtproxymax profile list
mtproxymax completion
```

### 自定义 Telegram 基础设施地址

在官方 Telegram 地址受限的地区，可以设置自定义镜像：

```bash
mtproxymax tg-urls get
mtproxymax tg-urls set secret https://mirror.example.com/getProxySecret
mtproxymax tg-urls set config-v4 https://mirror.example.com/getProxyConfig
mtproxymax tg-urls set config-v6 https://mirror.example.com/getProxyConfigV6
mtproxymax tg-urls clear
```

### 广告标签

从 [@MTProxyBot](https://t.me/MTProxyBot) 获取广告标签：

```bash
mtproxymax adtag set <hex_from_MTProxyBot>
mtproxymax adtag show
mtproxymax adtag clear
mtproxymax secret adtag <label> <tag>
mtproxymax secret adtag <label> clear
```

## 配置文件

默认安装目录为 `/opt/mtproxymax`：

| 路径 | 用途 |
|---|---|
| `/opt/mtproxymax/mtproxymax` | 主程序 |
| `/opt/mtproxymax/settings.conf` | 全局设置 |
| `/opt/mtproxymax/secrets.conf` | 用户密钥与限制 |
| `/opt/mtproxymax/upstreams.conf` | 上游代理 |
| `/opt/mtproxymax/config.toml` | telemt 引擎配置 |
| `/opt/mtproxymax/admins.conf` | Telegram 管理员角色 |
| `/opt/mtproxymax/backups/` | 本地备份 |
| `/etc/systemd/system/mtproxymax.service` | 代理服务 |
| `/etc/systemd/system/mtproxymax-telegram.service` | 定期维护和可选的 Telegram 机器人服务 |

这些文件可能包含代理密钥、机器人令牌和其他敏感数据。请限制访问权限，不要提交到公开仓库或粘贴到公开问题中。

## 防火墙与端口转发

使用 UFW：

```bash
sudo ufw allow <port>/tcp
sudo ufw status
```

使用 firewalld：

```bash
sudo firewall-cmd --permanent --add-port=<port>/tcp
sudo firewall-cmd --reload
```

如果服务器位于家庭路由器之后，还需要将公网 TCP 端口转发到服务器的局域网 IP。使用 CGNAT 的网络通常无法直接配置入站端口转发，请向运营商申请公网 IP 或使用具备公网入口的服务器。

## 故障排查

首先运行综合诊断：

```bash
sudo mtproxymax doctor
sudo mtproxymax verify
sudo mtproxymax status
sudo mtproxymax logs
```

常见检查项：

- 确认 Docker 服务正在运行：`systemctl status docker`。
- 确认代理容器存在：`docker ps -a`。
- 确认端口正在监听：`ss -lntp`。
- 确认主机防火墙和云服务商安全组都已放行 TCP 端口。
- 确认 FakeTLS 域名可访问并拥有有效 TLS 证书。
- 确认系统时间准确，必要时启用 NTP。
- Telegram 机器人异常时，检查令牌、聊天 ID、网络连通性及 `mtproxymax-telegram` 服务日志。

```bash
journalctl -u mtproxymax -n 100 --no-pager
journalctl -u mtproxymax-telegram -n 100 --no-pager
```

OpenRC 系统使用 `rc-service mtproxymax-telegram status` 检查状态，日志位于 `/var/log/mtproxymax-telegram.log` 和 `/var/log/mtproxymax-telegram.err`。

## 安全建议

- 为每位用户创建独立密钥，不要多人长期共用同一密钥。
- 为用户配置合理的配额、连接数和到期时间。
- 定期轮换管理员凭据、机器人令牌和敏感密钥。
- 将备份保存在服务器之外，并验证恢复流程。
- 仅开放 SSH、代理端口以及明确需要的管理端口。
- 使用 SSH 密钥登录，禁用不必要的密码登录和 root 远程登录。
- 升级前先创建备份，并查看更新日志。

## 更新

```bash
sudo mtproxymax backup
sudo mtproxymax update
```

脚本会从当前项目仓库下载新版本，并在替换前执行 Bash 语法校验。

### 1.4.2-LTS 更新内容

- 固定 telemt 3.5.17，升级时校验镜像版本，构建失败时保留正在运行的代理。
- Telegram 管理菜单支持流量历史、定期报告和按用户查看链接。二维码在本机生成。
- 兑换码核销增加并发锁，流量重置支持按服务器或全部用户分别执行。
- 引擎设置支持 IPv4 ME NAT 参数，并保留本分支的 Middle-End 容量上限和新旧流量指标兼容。

### 1.4.1-LTS 更新内容

- 引擎升级到 telemt 3.5.7，保留本项目中文界面、Telegram 按钮菜单与安装更新源。
- 修复 LXC 内存识别与容器恢复，新增 CPU、内存限制查看、设置和清除命令。
- 支持 OpenRC 机器人服务和开机自启，配置向导会停止旧轮询进程后再获取会话 ID。
- 经销商 `reseller` 仅能管理兑换券和使用公共自助功能；管理员命令及按钮均检查权限，未知角色拒绝管理操作，越权请求写入审计日志。
- 配置热重载改为原地写入和目录挂载，避免容器继续读取旧文件；副实例使用独立配置，发现配置未同步时尝试重启，重启失败会返回错误。
- 伪装后端显式设置优先于 Cover Shield 回退目标，并提示指向代理自身端口的循环风险。
- 更换 FakeTLS 域名默认保留原始密钥；非交互模式需要显式传入 `--rotate` 才重新生成密钥。
- 多实例按 metrics/stats 端口对分配，默认首个副实例使用 `9092/9093`，避免与主实例冲突。

## 项目与相关组件

- 项目仓库：[anlo7676/MTProxyMax](https://github.com/anlo7676/MTProxyMax)
- telemt 引擎：[telemt/telemt](https://github.com/telemt/telemt)
- Telegram 官方 MTProxy：[TelegramMessenger/MTProxy](https://github.com/TelegramMessenger/MTProxy)
- 广告标签机器人：[@MTProxyBot](https://t.me/MTProxyBot)

## 许可证

MTProxyMax 管理脚本采用 [MIT 许可证](LICENSE)。

随 Docker 镜像提供的 telemt 引擎采用 [Telemt Public License 3（TPL-3）](https://github.com/telemt/telemt/blob/main/LICENSE)，使用、再分发或修改时应遵守其许可证要求。

## 致谢

感谢 telemt、Telegram MTProxy 以及相关开源项目的作者和贡献者。
