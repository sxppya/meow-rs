# 真机回归清单（meow-rs sxppya fork）

照着做即可。两台设备分开验，一台通了不算另一台通：
小米 17 Max（BoxProxy 核心位，ebpf local cgroup + shared wlan2 热点）、
Redmi AX6000（Nikki 核心位 `/usr/libexec/mihomo`，shared br-lan）。

产物来自 `.github/workflows/sxppya-build.yml` 的 artifact：
`meow-android-arm64`（手机）、`meow-openwrt-aarch64-musl`（路由器裸二进制，
推荐用法；同 artifact 里的 ipk 见 `packaging/openwrt/README.md`，AX6000 默认不用 ipk）。

## 0. 先知道的已知缺口（见 docs/ebpf-port.md）

self-bypass 出站钩子与 Android netd placeholder takeover 均已移植
（P4 合并），但运行时 BPF 从未在真机验过——开发 VM 的 seccomp 挡
`bpf()`。真机第一步就是验这两条，卡住按回滚走并回报日志：

1. **self-bypass（待真机验）**：出站拨号已注册 cookie，预期不回环。
   若仍回环：外网全挂、连接数/CPU 暴涨、日志刷屏。启动日志应有
   sock_release cleanup 模式一行（attached 或 LRU 老化，Android 上
   被拒是预期无害警告）。
2. **Android netd takeover（待真机验）**：小米 17 Max 是 Android 17，
   预期启动日志每程序一行 `attached to cgroup/connect4 via
   legacy_netd_replace` 加接管汇总 warn；失败形态与回报方式见
   docs/ebpf-port.md 的 On-device failure shapes 一节。attach 失败
   是响亮报错、listener 不启动，不会静默直连。
3. `include-package`/`exclude-package` 启动即报错（纯二进制无
   PackageManager）：先在真机 `cmd package list packages -U <pkg>`
   查 UID，改用 `include-uid`/`exclude-uid`。
4. `bypass-rule-set` 前缀是启动时快照，provider 更新后不刷新；改 cnip 后需重启核心。

## 1. 通用准备

- [ ] artifact 的 sha256 与 workflow 输出的 `.sha256`/`SHA256SUMS` 对得上
      （`sha256sum <file>`），对不上不要上机。
- [ ] 记下当前 liuran001 核心的体积和版本（对比基准，也是回滚确认）：
      手机/路由器上对现核心文件 `ls -l`，核心在跑时 `<core> -v` 或面板看版本。
- [ ] 配置不动。换核只换二进制；配置目录、订阅、规则、Model 文件原地保留。
      **不要**把含真实订阅链接/secret 的配置或完整日志发出来，回报前先脱敏。
- [ ] 选能随时回滚的时间做：手机保持 root shell 可用（KernelSU），
      路由器保持 SSH/LuCI 可达，且不依赖代理本身（局域网直连）。

## 2. 小米 17 Max：BoxProxy 换核

### 2.1 定位与备份

```sh
su
ps -A | grep -i mihomo            # 找到核心 pid（名字可能是 mihomo/meow/自定义）
readlink /proc/<pid>/exe          # 核心真实路径，下面记作 $CORE
ls -lZ $CORE                      # 记下大小、权限、属主、SELinux context
sha256sum $CORE
cp -a $CORE $CORE.bak-liuran      # 备份，确认成功再继续
ls -l $CORE.bak-liuran
```

- [ ] 备份文件存在且大小与原核心一致。配置目录顺手确认：
      BoxProxy 的 mihomo 配置目录（含 config、rules/、proxies/、Model 文件），
      下面记作 $DIR；`ls -lt $DIR | head` 看 Model 文件在不在、更新时间。

### 2.2 先离线验，再替换

```sh
cp /sdcard/Download/meow-android-arm64 /data/local/tmp/meow
chmod 755 /data/local/tmp/meow
/data/local/tmp/meow -v                       # 能执行、打印版本
/data/local/tmp/meow -t -d $DIR -f $DIR/<配置文件名>   # 配置校验通过
```

- 通过判据：`-v` 正常输出；`-t` 无 error 退出。
- 失败回报：完整 stderr。`CANNOT LINK EXECUTABLE ... libc++_shared.so not found`
  = Android 产物带了共享 STL 依赖（见 docs/packaging-sxppya.md），不要硬上，
  回报 workflow 的 NEEDED 检查结果；`Permission denied` 先查文件系统 noexec
  （/sdcard 上不能直接执行，必须放 /data 下）。

### 2.3 替换与启动

```sh
# BoxProxy 里先停核心（界面停，或按其方式停服务），确认进程没了
ps -A | grep -i mihomo
cp /data/local/tmp/meow $CORE
chmod 755 $CORE
chown <原属主>:<原属组> $CORE        # 与 2.1 记录一致；原为 root:root 就保持
chcon --reference=$CORE.bak-liuran $CORE   # SELinux context 对齐原核心
ls -lZ $CORE                          # 与备份逐项对一遍
# BoxProxy 里启动核心
```

- [ ] 启动后进程在跑且不反复重启（观察 1 分钟，pid 不变）。
- [ ] 面板能开（127.0.0.1:9090/ui/），版本显示为 meow，策略组/节点都在。
- [ ] 启动日志无 ebpf attach 失败（见第 5 节日志收集）；有
      `not ported`/attach/权限类 error = 已知缺口 2 命中，直接回滚并回报。

### 2.4 回滚（手机）

```sh
# BoxProxy 停核心后：
cp -a $CORE.bak-liuran $CORE
chmod 755 $CORE
chcon --reference=$CORE.bak-liuran $CORE
# BoxProxy 启动，确认面板版本回到 liuran001、外网恢复
```

## 3. 手机逐项验证

每项记：通过 / 失败 + 现象。失败时回报该项「回报什么」列的内容（脱敏）。

| # | 项 | 操作 | 通过判据 | 失败回报什么 |
|---|---|---|---|---|
| 1 | 本地流量捕获 | 打开任意国外站点/App；看面板「连接」 | 能打开；连接列表出现对应域名/IP、走预期策略组 | 面板连接截图、核心日志尾部 200 行 |
| 2 | cnip bypass（国内直连） | 打开国内站点/App；面板看连接；对比换核前延迟 | 国内流量 DIRECT 或根本不进连接列表（bypass 命中）；延迟与换核前同量级 | 连接列表里国内 IP 的走向、日志 |
| 3 | DNS hijack | App/系统里手动设 DNS 为 8.8.8.8 后解析国外域名（如终端 `nslookup`/`dig`，无工具则看面板 DNS 查询与连接域名） | 仍拿到 fake-ip（198.18.0.0/16）或经核心解析的结果，不直达 8.8.8.8 | 解析结果、面板连接、日志中 dns 相关行 |
| 4 | fake-ip | 解析国外域名、国内域名各一 | 国外返回 198.18.x.x（v6 为 fdfe:dcba:9876::/48 段）；cn 规则域名返回真实 IP（fake-ip-filter real-ip） | 两个域名的解析结果原文 |
| 5 | QUIC UDP/443 拦截 | Chrome/YouTube 打开视频；面板看 UDP 443 连接 | 非 cn 的 UDP/443 被「无网」拒绝、自动回落 TCP 正常播放；不卡死 | 面板 UDP 连接走向、播放现象 |
| 6 | 抖音 | 刷视频 2 分钟、进直播/评论、看定位相关表现 | 流畅不转圈；面板连接走 DIRECT/抖音定位组预期走向 | 卡顿时间点、面板连接、日志 |
| 7 | 热点 shared（wlan2） | 开热点，另一台设备连上：开国外站点、国内站点、解析域名 | 连热点设备国外走代理、国内直连、DNS 正常；手机本机同时正常 | 第二台设备的现象 + 面板连接（看源 IP 是否为热点网段） |
| 8 | smart 选路与面板 | 面板看香港/台湾/日本/美国/狮城/DNS 组当前节点；手动测速一轮；持续用 10 分钟再看 | 组内有当前选中节点、测速有延迟值、流量走选中节点；不出现全组无节点/全超时 | 面板截图、日志中 smart 相关行 |
| 9 | Model-large 加载 | 启动日志 grep -iE 'lgbm\|lightgbm\|model'；`ls -lt $DIR` 看模型文件时间 | 日志有模型加载成功字样（或至少无加载失败 error），且 smart 组在选路 | grep 原文、模型文件名/大小/时间 |
| 10 | self-bypass（不回环） | 持续国外流量 5 分钟（视频/测速）；看 CPU（`top`）、面板连接总数 | CPU 正常量级、连接数不暴涨、外网稳定；日志不刷屏重复拦截 | top 截图、连接数、日志尾部 |
| 11 | 网络切换与休眠 | Wi-Fi↔移动数据切换、锁屏 5 分钟后解锁、开关飞行模式 | 每次切换后 30 秒内恢复，核心不重启（pid 不变） | 哪一步没恢复、pid 是否变、日志 |
| 12 | IPv6 | 有 v6 的网络下打开 v6 站点/看面板连接 | v6 流量走向符合配置（代理或直连），不黑洞超时 | 现象 + 面板连接 |

## 4. AX6000：Nikki 换核（覆盖法，二选一选这个）

ipk 法（`meow-nikki-core_*.ipk`）只在没有包拥有 `/usr/libexec/mihomo` 时用，
原因见 `packaging/openwrt/README.md`；默认走覆盖法。

### 4.1 备份与替换

```sh
ssh root@192.168.6.1
ls -l /usr/libexec/mihomo
sha256sum /usr/libexec/mihomo
df -h /overlay                       # overlay 空间够放备份+新核（各约十几 MB）
ls /etc/init.d/ | grep -i nikki      # 确认服务名，下面记作 nikki
cp -a /usr/libexec/mihomo /usr/libexec/mihomo.bak-liuran
/etc/init.d/nikki stop
# 把 meow-openwrt-aarch64-musl 传到路由器 /tmp/ 后：
/tmp/meow-openwrt-aarch64-musl -v     # 先验能执行（chmod 755 后）
cp /tmp/meow-openwrt-aarch64-musl /usr/libexec/mihomo
chmod 755 /usr/libexec/mihomo
/etc/init.d/nikki start
logread | tail -n 100                # 看启动日志
ps w | grep -i mihomo
```

- [ ] 进程在跑不反复重启；面板（路由器 IP:9090）能开、版本为 meow、组/节点在。
- [ ] 启动日志无 ebpf attach 失败；shared br-lan 相关 error 直接回滚回报。

### 4.2 路由器逐项验证（局域网一台设备上做）

| # | 项 | 通过判据 |
|---|---|---|
| 1 | shared 捕获 | 局域网设备国外站点走代理（面板连接源 IP 为该设备）、国内直连 |
| 2 | cnip bypass | 国内 IP 不进代理或 DIRECT，延迟同换核前量级 |
| 3 | DNS hijack + fake-ip | 设备手动设 8.8.8.8 仍被劫持；国外域名得 198.18.x.x，cn 域名得真实 IP |
| 4 | QUIC UDP/443 | 非 cn UDP/443 被拒并回落 TCP，视频正常 |
| 5 | smart + Model | 面板各 smart 组有选中节点、测速有值；日志 grep -iE 'lgbm\|model' 无加载失败 |
| 6 | self-bypass | 持续流量 CPU/连接数正常，日志不刷屏 |
| 7 | 重启持久 | 路由器重启后 Nikki 自动起、核心仍是 meow（`ls -l /usr/libexec/mihomo` 大小未变回）、局域网代理正常。注意：固件升级/Nikki 升级可能覆盖核心，升级后复查这一项 |

### 4.3 回滚（路由器）

```sh
/etc/init.d/nikki stop
cp -a /usr/libexec/mihomo.bak-liuran /usr/libexec/mihomo
chmod 755 /usr/libexec/mihomo
/etc/init.d/nikki start
# 确认面板版本回到 liuran001、局域网外网恢复
```

## 5. 日志收集

回报前脱敏：删订阅链接、secret、节点密码/UUID；只发相关片段。

手机：

```sh
su
# 核心日志：BoxProxy 界面日志页，或核心进程的 stdout 落点（以实际为准）
logcat -d -t 500 | grep -iE 'mihomo|meow|boxproxy|ebpf' | tail -n 200
dmesg | grep -iE 'bpf|verifier' | tail -n 50     # BPF 加载失败时看 verifier 报错
```

路由器：

```sh
logread | grep -iE 'nikki|mihomo|meow|ebpf' | tail -n 200
logread -f    # 复现问题时实时看，Ctrl-C 停
dmesg | grep -iE 'bpf|verifier' | tail -n 50
```

关键字速查：`ebpf`/`attach`/`cgroup`/`classifier`（拦截面是否起来）、
`lgbm`/`lightgbm`/`model`（Model-large）、`smart`（选路）、
`fake`/`dns`（解析面）、`panic`（panic=abort，出现即核心已死，看重启）、
`error`/`warn` 全扫一遍启动段。

## 6. 回报格式

```
设备：17 Max / AX6000
产物：artifact 名 + sha256 前 12 位 + 体积；原 liuran 核心体积
启动：成功 / 失败（附启动日志脱敏片段）
逐项：1-12（手机）/ 1-7（路由器）逐项 通过/失败+现象
回滚：是否已回滚、回滚后是否恢复
```
