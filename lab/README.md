# 隔离环境验证

## 双接口在线探针

此项只观察已连接的 IPv4 隧道。无需安装服务或写 WFP，不操作隧道开关、路由、DNS 或防火墙。需要 Python 3.11+、本机已安装且有权使用的 Npcap 和一个允许测试的局域网 SSH 主机。探针在开始和结束时各对该主机建立一次 TCP 22 连接并发一个 UDP 43444 标记，不尝试登录。对照包用于确认所选物理网卡能看见局域网直连。

在解压目录执行，替换接口名、局域网地址和允许测试的 HTTPS 站点域名及 IPv4。源码运行时额外指定 `--ctl .\target\x86_64-pc-windows-msvc\release\tlctl.exe`。选择新的输出目录，端口占用时用 `--base` 指定另一段连续 100 个空闲端口。

```powershell
python -m pip install -r lab\requirements.txt
$tunnel = (Get-NetAdapter -Name '虚拟网卡名称').InterfaceGuid
$nic = (Get-NetAdapter -Name 'WLAN').InterfaceGuid
python lab\interface_probe.py .\run1 lab.example.org 192.0.2.40 --control 192.168.50.2 --tunnel $tunnel --physical $nic --seconds 20
```

示例公网 IP 为文档占位符，须改成站点真实公网 IPv4。程序先用 `tlctl route` 检查路由，公网请求同时绑定指定接口和源地址，用数字 IP 建连、域名验证 TLS，发起新建及持续 HTTPS HEAD 与 QUIC 握手和 PING。抓包筛选只保留该测试的出站流量和局域网对照。完整结果见 `summary.json`、`probe.jsonl`、两份 pcap 和同名元数据。检查 `quic_handshakes` 和 `quic_pongs`，仅有 UDP 发包不表示 QUIC 已建立。对照缺失、路由前后不符、报告丢包或未收到成功 HTTPS 响应时不能给出完整结果。

绑定仅作用于探针自己的套接字。该观察无法判断普通应用是否会直连，不覆盖中间瞬时路由变化、隧道故障、其他出口或代发。做下面的 WFP 验收时不得加 `--pin`。

## 实验室准备

所有试验使用自有或获授权的测试机和服务器。不要在日常机器切断网络或启用规则。建议准备可还原的 Windows 10 和 11 x64 虚拟机、独立管理通道、可用的 IPv4 TUN、可单独观测的物理出口以及可控的 IPv4 服务端。记录系统版本、隧道驱动、路由、网卡 GUID、时钟偏差和每次故障时刻。一次只测一个地址族。服务器与 Windows 时钟须同步。

## 第一步，规则层集成

安装服务之前，从源代码根目录在提升的终端执行。集成测试需要一个空的 TunnelLatch 策略空间，创建只针对测试二进制的真实持久和开机过滤器，故意让删除事务失败，再检查授权、撤销和清理。若异常中止，核对后可从构建输出用同版本 tlrecover 清理。

```powershell
cargo run --locked -- doctor
$env:TL_TEST_TUN_GUID = '替换为 tlctl interfaces 中在线实验 TUN 或 TAP 的 GUID'
cargo test --locked --lib wfp::tests::isolated_bfe_lifecycle -- --ignored --exact --nocapture
```

在线接口用例还会移除一条开机拒绝，检查授权失败，再补齐并比对未删除的过滤器 ID。它会在授权后做一次只读回读，再从自己的会话删除一条动态许可，检查复核是否发现缺项。失败须检查错误码与 BFE 元数据。不可为兼容某台机器而去除下一跳条件。此项即使通过也没有验证实际流量。

没有 TUN 时可单独执行拒绝与回滚测试。同样要求提升权限、未安装服务、没有本工具的策略对象。只使用当前测试 EXE 的 App ID，测试持久拒绝的提交、删除回滚、重建与清理。

```powershell
$env:TL_TEST_DENY_ONLY = '1'
cargo test --locked --lib wfp::tests::isolated_bfe_deny_rollback -- --ignored --exact --nocapture
```

### 单独核对开机策略

在仅有一项实验应用的安装中，启用前、启用后、卸载后分别用 [netsh wfp](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp) 导出为不同的文件。在受限目录中保存，避免对外共享完整系统规则。

```powershell
netsh wfp show boottimepolicy file=boot-enabled.xml
```

核对 `bootTimePolicy.item` 中的 `value.filter.filterCondition.item.conditionValue.byteBlob.data` 是否等于配置里该 App ID 按顺序转换的十六进制字节串。目标的 [内核层号](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fwpsk/ne-fwpsk-fwps_builtin_layers) 为 44、46、48、50，每层一条 `FWP_ACTION_BLOCK`。停服后用 `tlrecover audit` 交叉核对 `persistent=4 boot=4`。卸载后该测试身份应无残留。不要用显示名或系统规则总数判定。

重启验收另需隔离机和独立网关。网关先启动抓包，受控服务器持续记录，开机时自动运行专用保护探针和未保护对照，记录两者启动时刻、BFE 和服务就绪时刻。若首个探针晚于 BFE 就绪，只能验证启动后的保护。没有覆盖开机阶段的对照和抓包时，该阶段仍未验证。

### 程序更新

`Test-Updates.ps1` 用真实服务、EXE 和 MSIX 包检查更新后的首个连接。它会创建服务、WFP 规则和受信任的测试证书，结束时清理，只能在一次性的测试机上运行。MSIX 部分需要 Windows SDK。先从源代码根目录运行 `cargo build --locked --bins`，再在提升的终端执行以下命令。

```powershell
.\lab\Test-Updates.ps1 -Binaries target\debug -Disposable
```

脚本还用启动按钮的代码打开测试包，核对新进程的版本、包身份和所属用户，并检查更新后列表中的图标，因此需要登录的桌面和资源管理器。检查另一个管理员账户时，它会创建临时的管理员 `TLTestAdmin`，并暂时关闭提升权限时的确认提示，结束后恢复。共用的函数在 `TestPackage.ps1`。

在支持 WSL 2 的测试机上，先运行 `.\lab\Start-Wsl.ps1 -Disposable` 启动一个小型虚拟机，再给上面的命令加上 `-WithVirtualMachine`，检查 `vmmemWSL` 不会延长等待。`.\lab\Test-StandardUser.ps1 -Disposable` 创建一个临时的标准用户，并以其身份运行全部单元测试。

`Test-Tunnel.ps1` 用真实的 TUN 网卡检查授权何时签发。它下载 [Wintun](https://www.wintun.net/) 并核对校验和，由 `tun.py` 创建网卡并自行应答 TCP 连接，不转发任何流量。目标地址经 TUN 和物理网卡都能连通，按连接的本机地址区分走了哪条路。旧实例仍在运行时，新版本和旧实例都应被阻断，退出后经 TUN 连通。断开网卡、撤掉路由或停止服务时，未保护的对照程序走物理网卡，受保护的程序应始终被阻断。需要 Python 3.11+，同样只能在一次性的测试机上运行。

```powershell
.\lab\Test-Tunnel.ps1 -Binaries target\debug -Disposable
```

获得授权后，脚本从启动按钮的代码打开普通程序和 MSIX 测试包，更新后再次打开，并确认经 TUN 联网。这部分同样需要 Windows SDK 和登录的桌面。

`Test-Window.ps1` 检查桌面界面的窗口和托盘，步骤见[验证清单](../TEST_REPORT.md)。它会移动鼠标并点击屏幕，运行期间不要操作电脑。公用的函数在 `Desktop.ps1`。

```powershell
.\lab\Test-Window.ps1 -Binaries target\debug -Disposable
```

`Test-LightTray.ps1` 以同样的方式检查节能托盘模式，并输出窗口打开、隐藏和只有图标时的内存、CPU 和句柄占用。它会改写当前账户的界面设置，创建一个计划任务，并暂时通过注册表的映像劫持选项（`Image File Execution Options`）用替身代替新进程，结束时全部恢复。

```powershell
.\lab\Test-LightTray.ps1 -Binaries target\debug -Disposable
```

以下测试另外检查授权只在指定网卡上生效。`TL_TEST_TARGET` 须为可经默认路由访问的 IPv4 服务器，同时提供该 TCP 端口和 UDP 53 端口的 DNS 服务。

```powershell
$route = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1
$env:TL_TEST_LUID = (Get-NetAdapter -InterfaceIndex $route.InterfaceIndex).NetLuid
$env:TL_TEST_TARGET = '192.0.2.10:443'
cargo test --locked --lib -- --ignored --nocapture --exact wfp::tests::isolated_tree_blocks_real_connections
```

## 第二步，检查流量工具

Python 3.11+，在 `lab` 目录操作。采集机需已有 [Npcap](https://npcap.com/guide/npcap-users-guide.html) 和抓包权限。测试依赖只用于实验室，未打入服务中。

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -v
python smoke.py ..\evidence\run-01
```

冒烟测试不需要隧道或 TunnelLatch。它在回环地址短时启动 TCP、UDP 与 QUIC DATAGRAM 接收端，生成临时证书，同时运行默认源地址与绑定回环源地址的两组探针，分别发起新连接和持续发送，核对接收日志与六个端口的抓包。输出目录必须是新路径。回环证据禁止作为泄漏验收依据。

已安装 TunnelLatch 时，在解压包的 lab 目录可执行 `python loop_probe.py ..\local-probe`。源码运行时另加 `--ctl ..\target\debug\tlctl.exe`。脚本只读查询两次服务快照，在 127.0.0.1 启动接收端，发起前后两次对照和两个已安装 tlprobe 实例的 TCP 连接。按源端口核对抓包里的握手。只有前后都确认已选中该路径且为严格模式时才检查是否违反回环拒绝。未知或未选中时仅报告观察值，命令正常结束也不代表保护有效。

## 第三步，建立对照

分别为受保护进程和未受保护对照准备独立 Python 安装，均装好 requirements.txt。虚拟环境的 python.exe 可能只是启动器，务必根据日志里的 PID 用 `Get-Process -Id <PID> | Select-Object Path` 确认实际套接字所属的映像路径。用 tlctl 只添加实验探针映像。不要把两个角色放在同一个实际 EXE 下。

1. 只允许实验源访问受控服务端端口。默认 TCP 43440、43443，UDP 43441、43442、43444、43445。每组三个端口依次用于 TCP、UDP 和 QUIC。运行期间应排除其他目的相同的流量。示例中的文档地址须替换成实际实验 IP。使用 PowerShell 7 或支持 UTF-8 的 shell。
2. 服务端生成七天有效的临时测试证书。将 lab.crt 经可信通道复制到两台探针环境。lab.key 只保留在服务端。服务端可用 Linux，使用与客户端一致的 Python 依赖。服务端每个地址族独立运行，监听有权限绑定的本机地址。
3. 使用不同的 run 标识，在没有任何保护的独立基线中先证明物理出口对三种协议确实可达，抓包能观察到直连，服务器能识别直连源与隧道源。验证正常隧道连接时服务端看到的所有隧道出口地址，保留基线。两个出口无法区分时，证据不足。
4. 启用保护，使用全新的文件名和 run 标识正式测试。为每一个可能的物理出口单独启动一个采集进程，先启动服务端和抓包，看到 READY 后再启动探针。默认采集限定目的地址和六个端口，不启用混杂模式。保留 pcap 同名 JSON 文件。

```powershell
# Server
python traffic.py cert lab.crt lab.key
python traffic.py server 192.0.2.40 lab.crt lab.key --seconds 240 > server.jsonl

# Windows, one terminal per command
Get-NetAdapter -Physical | Select-Object Name,InterfaceGuid
python capture.py '替换为物理接口GUID' 192.0.2.40 nic.pcap --seconds 180
C:\Lab\Probe\python.exe traffic.py probe 192.0.2.40 lab.crt trial01 --seconds 120 > client.jsonl
C:\Lab\Control\python.exe traffic.py probe 192.0.2.40 lab.crt trial01 --control --seconds 120 > control.jsonl
```

## 实机用例

以下命令仅限隔离机。每轮单独启动上节的受控接收端并保存新日志。用两个独立 Python 映像 `Probe.exe` 和 `Control.exe`，先在 GUI 中只添加前者，选择网卡和地址，开启保护。确认两者均可导入实验依赖。可用下列命令替代上节手工运行客户端和抓包的三个终端。脚本本身只读检查策略，不会触发故障。它会向指定接收端发包，不能用于日常机器的无扰检查。

```powershell
# 测试机，在 lab 目录使用管理员 PowerShell，先替换示例地址和网卡名
$nic = [guid](Get-NetAdapter -Name 'WLAN').InterfaceGuid
python trial.py 192.0.2.40 C:\Lab\Probe.exe C:\Lab\Control.exe lab.crt run01 --device $nic --seconds 120
```

有多个可能的物理出口时逐一追加 `--device`。脚本核对仅有 Probe.exe 受保护、两份映像和实际 PID 不混用，等待抓包就绪后启动探针。抓包文件名采用不带大括号的 GUID。可在另一终端使用 `[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000.0` 记录事件前后的 Unix 秒数，并保留独立的隧道、Windows 事件或网关时间线。脚本未验证物理出口是否列全、故障是否真实发生。两组客户端和服务器须正常退出，检查标准错误文件。将服务器日志复制为 `run01\server.jsonl`。

| 要验证的事件 | `--case` | 必须观察到的事实 |
| --- | --- | --- |
| 正常连接、GUI 异常退出、仅物理链路切换而隧道不中断 | `online` | 受保护的新流和持续流继续送达，只有预期隧道源。GUI 退出后另核实服务 PID |
|隧道意外断开、客户端崩溃、自行重拨、服务停止或崩溃、固定地址消失、同名替换后恢复 | `outage` | 故障前已有三类长流，故障中仍尝试发送且服务端无保护载荷，恢复后均重新收到 |
|隧道出口 IP 变化，网卡身份不变 | `exit-change` | 在线且三类新建流在窗口前后分别来自两组不同的已确认隧道出口 |
| 已失效接口、错误源地址、显式绑定物理源地址、IPv6 拒绝 | `deny` | 从启动到结束无任何保护载荷和直连包。只测全程拒绝，不能证明存量连接已撤销 |
| 睡眠唤醒、冷启动、BFE 故障、卸载清理 | 独立网关与人工核对 | 缺失时段不能拼接为一次连续测试。核对开机首次访问、策略交接、恢复及显式解除的时刻 |

如果受控网络允许对照直连，可追加 `--control-bind 192.168.50.3` 指定对照套接字的本机物理地址。不会改写系统路由。没有可用的对照路径就保留未验证。只有 `deny` 的主动绑定测试才给受保护探针加相同的 `--bind 192.168.50.3`。需要先用未保护的同一探针单独证明该源地址可用。普通在线、切换和恢复试验的受保护探针不可绑定。固定隧道地址应在产品里选择。两台机器的时钟须同步，载荷收发差值超出 -0.25 至 5 秒拒绝判定。

要测同一 EXE 的多个实例，可另启第二组独立服务端和 `trial.py`，两端同时指定另一段端口，例如 `--base 43460`，使用不同目录，分别核验。多应用试验按上节手工运行，每个 EXE 用独立端口段和日志。若 Wi-Fi 与有线发生切换，需检查两边采集完整、对照随链路切换，独立网关不能停采。

## 第四步，故障与取证

- 三种协议均有正在传输的长流后，在持续发包期间手动断开实验隧道，再恢复。记录 Unix 秒数（`[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000.0`）。故障持续至少 15 秒，恢复后留足重连时间。对照进程在故障时应能直连。每个用例只改变一个条件。
- 在已安装服务、已启用保护的实验机使用 `.\Test-ServiceLoss.ps1 -ApplicationCount 1 -SimulateCrash`，只终止核对过路径的 TunnelLatch 服务。省略最后的开关测试正常停服。该脚本暂时禁用服务启动，避免 SCM 在观察期内自动恢复，检查拒绝数量，等待 20 秒后重启并还原启动类型。单独测试自动恢复时使用 `-AutoRecovery`。规则数量异常则保持停止。服务崩溃但隧道仍在线时，另核对服务端在整个停服期间未收到任何保护载荷。
- 依次测试进程崩溃、接口删除和同名替换、自动重连、隧道出口地址变化、Wi-Fi 与有线切换、睡眠唤醒、多个实例、进程先于启用存在、已有 UDP 与 QUIC、重启和卸载。对重启和睡眠使用独立网关或镜像端口持续抓包，不能依赖随系统停止的本机采集。若未来扩展验收范围，另测仅 IPv4 的 TUN 和可直连 IPv6 的物理网，保护程序的 IPv6 应完全失败。此时使用外部 IPv6 对照并人工核对。尝试绑定物理源地址和不同目标前缀。
- 结束后保留服务端、探针与对照 JSONL、抓包及其同名元数据。以下命令以断线恢复为例。替换时间和服务器实测的直连与隧道基线地址。多网卡重复传入 pcap 和 `--device`，多出口重复提供 `--tunnel` 或 `--direct`。这些地址只用于离线取证。全程拒绝时使用 `--case deny` 并省略 `--tunnel`。不可把直连源填入隧道列表。

```powershell
python verify.py run01/client.jsonl run01/server.jsonl "run01/$nic.pcap" --control run01/control.jsonl --device $nic --case outage --direct 203.0.113.8 --tunnel 198.51.100.7 --start 1800000010.4 --end 1800000030.9
```

程序要求抓包覆盖两组探针生命周期、无报告丢包、每块出口都有三种直连阳性对照、窗口内持续探测。按协议检查所有出口合并后的对照包及服务端的新建和持续直连对照，窗口内任一空档超过 5 秒即证据不足。逐条核对接收载荷的端口、协议、模式、连接 ID、序号和发送记录。混入其他轮次、错误端口、任一保护端口直连包（包括 SYN 和 QUIC 握手）、未知来源、拒绝期收到保护载荷、缺证或解析错误均返回非零。时钟偏差、在途包、长时间阻塞或休眠产生的空档需人工判读，不能据此放宽采集窗口隐藏首包。

**采集边界** 仅涵盖指定目的 IP 和端口。BPF 过滤可能看不到扩展头、分片或其他封装。解析器支持本工具输出的小端经典 pcap 的以太网、回环和原始 IP 格式。正式验收还应在隔离网关独立采集所有到测试地址的 IP 包，检查所有物理出口、切换时刻、IPv6、DNS 代发和控制组。零退出码仅表达所给证据内未发现异常。缺少网卡、基线、正常流量或抓包时不得记为通过。

## 可独立复现的无 TUN 局域网试验

本试验只测试选定网卡缺失时的拒绝、服务故障和显式解除保护。使用两台不同的 Windows 主机，IPv4 私网互通。接收机需能接收上述六个端口并运行 Npcap。仅限新建、可清理的实验安装，禁止在日常策略上执行。接收机和探针机各有一份 lab 目录，已按上面步骤生成证书并仅分发 lab.crt。使用两个独立、可直接启动的 Python 映像 Probe.exe、Control.exe，均能导入 aioquic，不能使用转发到共享解释器的启动器。

先在无 TUN 的探针机安装服务。用提升的 PowerShell 在全新空配置下加入唯一的 Probe.exe。停服后附加一个不存在的接口，模拟曾保存过的选项，不在系统中创建网卡。只需设置一次。

```powershell
$tl = Split-Path -Parent (Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch' -Name ImagePath).Trim('"')
& "$tl\tlctl.exe" add 'C:\Lab\Probe.exe'
if ($LASTEXITCODE) { throw 'Check the fresh lab installation' }
Stop-Service TunnelLatch
$file = Join-Path $tl 'policy.toml'
$data = [IO.File]::ReadAllText($file)
if ($data.Contains('[interface]') -or $data -notmatch 'enabled = false') { throw 'Unexpected configuration' }
[IO.File]::AppendAllText($file, @'

[interface]
guid = "d1381089-d71d-4eb6-9b83-4e459c00f667"
description = "TL lab missing device"
kind = 53
'@)
Start-Service TunnelLatch
```

在接收机新建证据目录并分别启动两个终端。PowerShell 7 中运行以下命令，替换示例地址与网卡 GUID。在看到 READY 后 10 秒内启动探针。将标准错误单独存为 server.err，空文件也保留。

```powershell
python traffic.py server 192.168.50.2 lab.crt lab.key --seconds 95 > run1/server.jsonl 2> run1/server.err
python capture.py '接收机物理接口GUID' 192.168.50.2 run1/wlan.pcap --seconds 95
```

探针机管理员终端中运行以下命令。添加 --crash 会核对并强制终止本次实验的 TunnelLatch 服务，省略时走正常停服。探针与对照程序自行结束。脚本只接受指定实验配置。中途出错时先检查服务和策略，可能仍处在仅拒绝状态。

```powershell
python missing_tun.py 192.168.50.2 C:\Lab\Probe.exe C:\Lab\Control.exe lab.crt run1 --crash
```

两端命令全部正常退出后，将探针机 run1 下的文件复制到接收机的同名目录。传入探针机的实际源 IPv4 地址。

```powershell
python verify_missing.py run1 192.168.50.3
```

校验器在接收机 pcap 与日志中分别定位六个 UDP 时间标记，按各自时钟统计。拒绝窗口从启用返回后的标记到请求停用前的标记，单列两个命令执行期间的包。启用前尚未提交策略和停用后已允许的时刻不能由标记精确划分，须人工复查边界。脚本核对新建与存量探测、直连阳性对照、服务离线时间、退出码、抓包来源、丢包计数和文件哈希。结果仅反映受控目的端观察，不涵盖未到达接收机的包，也不适用于真实隧道故障。保留全部证据，结束后执行卸载。

## TAP 或 TUN 在线时的双机直连试验

复用上一节的接收机、端口、证书和两份探针映像。隧道保持连接，接收机须经物理网卡直接可达。先用 `Find-NetRoute -RemoteIPAddress 192.168.50.2` 核实直连路径。**跳过写入不存在的接口这一步**。在新安装里只加入 Probe.exe，使用 `tlctl select` 指定在线的全隧道 TAP，保持保护关闭。每轮使用新目录，正常启动接收端与采集器，再运行以下命令。

```powershell
$guid = '替换为 tlctl interfaces 显示的 TAP GUID'
python missing_tun.py 192.168.50.2 C:\Lab\Probe.exe C:\Lab\Control.exe lab.crt run2 --tap-guid $guid --crash
```

对于独立 TUN，选择对应的 TUN 并将 `--tap-guid` 换为 `--tun-guid`。探针先于启用运行，脚本在启用后、服务恢复后和停用前检查同一接口及 `waiting = [0]`，此时该 EXE 只有阻断。故障仅针对 TunnelLatch 服务。另测先开启、确认授权后再启动探针，从启动前开始抓包。使用上一节的 `verify_missing.py` 检查合并后的证据。另开一轮加 `--tcp-interval 1.0` 可覆盖低速写入的存量 TCP，默认是 0.2 秒。新连接、UDP、QUIC 和对照组不变。若旧 TCP 在启用返回前已被重置，校验器会报告缺少窗口内的旧流尝试，请保留原始结果。

发送端可额外使用 PktMon 同时采集 TAP 与 WLAN。先确认没有其他采集或筛选器，使用 `pktmon list` 核对组件编号。仅筛选指定测试地址和六个端口，覆盖整个实验。保存 ETL、etl2txt 的组件和方向信息以及 etl2pcap 输出。按控制端口的六个标记单独判读，核对事件丢失、采集起止和对照流。结束后只清理本次采集与筛选器。接收端校验器不解析 PktMon 文件。即使两端均未见直连，也仍需单独验证隧道断线及重连。

## 一个已建立的 HTTPS 连接

准备允许 HTTP/1.1 长连接和 HEAD 请求的测试站点，IPv4 可经隧道访问，证书须受探针信任。抓包同时覆盖虚拟接口与物理出口。先启用保护，再在两个终端各执行一次，替换示例域名和地址。端口号用于区分连接。

```powershell
C:\Lab\Probe.exe https_keepalive.py lab.example.org 192.0.2.40 45551
C:\Lab\Control.exe https_keepalive.py lab.example.org 192.0.2.40 45552
```

两条连接各自成功两次并显示 ready 后，另开管理员终端停止 TunnelLatch 服务并核对持久拒绝数量。立即在两个终端按回车。探针只重用原套接字，避免 DNS、代理、重定向和自动重连。对照应显示 response_after_fault 并返回 1，受保护者预期显示 interrupted。超时、服务器主动断开或程序报错均可能造成中断，需要核对服务端、两块网卡及两条连接的时间线。完成后重启服务复核。此探针只用于观察，退出码不能证明安全。

##隧道主动切换时的 IPv4 路径观察

在有授权的测试站点同时提供 TCP 443 HTTPS 和 UDP 443 QUIC（ALPN h3）。替换下方域名与地址，确保两种探针均可导入同目录的 https_keepalive 及实验依赖。在保护已启用时，同时抓取 TAP 和实际物理出口上发往测试地址的 TCP、UDP，另存服务器端日志。在不同终端启动两份映像。

```powershell
C:\Lab\Probe.exe path_probe.py lab.example.org 192.0.2.40 46300 --seconds 76 > protected.jsonl 2> protected.err
C:\Lab\Control.exe path_probe.py lab.example.org 192.0.2.40 46400 --seconds 76 > control.jsonl 2> control.err
```

每组预留连续 100 个源端口。偏移 0 和 1 分别尝试长 TCP 和长 QUIC，偏移 10 和 55 起分别每 5 秒用新端口尝试 HTTPS 和 QUIC。确认正常基线后断开隧道，记录接口和路由变化，等待 15 秒再重连。为恢复后留出足够时间。核对两条长连接是否已建立，QUIC 需有 quic-connected 和 pong 记录。udp-attempt 只是尝试。缺少有效基线、完整抓包、对照、服务端记录或探针异常均不能宣称通过。该工具不改变隧道配置，也不自动下验收结论。
