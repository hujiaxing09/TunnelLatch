# TunnelLatch 架构

目标平台为 Windows 10/11 x64。本文先定义约束和可证伪的假设。维护计划与验证清单分别见 [PLAN.md](PLAN.md) 和 [TEST_REPORT.md](TEST_REPORT.md)。

## 安全边界

- Windows 服务在 LocalSystem 下持有策略。客户端只提交操作，服务从系统读取接口身份并生成规则。只信任本机管理员、SYSTEM、BFE、内核、隧道驱动与安装目录。普通用户不得写配置或修改授权。
- 保护单位是 WFP 的 ALE App ID。对本地固定磁盘上的 EXE 解析规范路径，按路径覆盖所有实例。不同路径的副本、子程序、系统 DNS Client、代理服务代发流量及共享宿主都需单独评估。V1 不支持纯系统代理、应用容器或依赖入站监听的服务。默认拒绝应用回环，可减少本地代理转发。需要时可按应用放行，见「本机回环」。
- 独立 TUN 或 TAP 从虚拟接口候选中由管理员明确选定。持久身份包含接口 GUID、描述和类型，别名只用于显示。每次重新获取 LUID。重建后 GUID 变化必须重新选择。此身份无法证明隧道对端、加密状态或特定地区。不请求公网地址。仅当 IPv4 有可用单播地址、路由和强主机发送约束时才尝试授权。
- 后台服务不改路由、不全局封网、不控制目标进程。只有用户在界面里选择并确认，才会结束指定实例或请求停止指定服务，由界面进程执行，后台服务没有这类接口。其它应用没有匹配的 App ID。管理员应避免将隧道承载进程加入列表。

## 覆盖更新的目录范围

`apps` 的可选字段 `scope` 是登记路径的开头部分，如 `C:\Apps\Editor\` 或 `C:\Program Files\Viewer `。没有此字段时仍按精确路径生效。旧版本遇到此字段会拒绝加载并保持阻断。

- **条件**　[FWP_MATCH_TYPE](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ne-fwptypes-fwp_match_type) 中的 `FWP_MATCH_PREFIX` 实际比较结尾，不能表示目录。App ID 是可排序的字节串，因此用 `FWP_MATCH_RANGE`，下限为目录的 App ID 前缀，上限为同一前缀加 512 字节 0xFF。单个文件名最长 510 字节，所以任何以该前缀开头的路径都在区间内，其他路径都不在。前缀保留末尾的反斜杠，`Editor2` 不会命中 `Editor`。
- **首包**　比较由内核在分类时完成，服务不监视目录，也不枚举文件。开机、持久和动态规则使用同一条件。
- **前缀来源**　从登记 EXE 的 App ID 截去范围之后的部分，并核对两者一致。复核时由盘符当前的设备名重新计算。登记的 EXE 被更新删除不影响授权。目录消失、被重定向或磁盘标识改变时撤销授权。磁盘标识改变时同时拒绝新旧两个位置。
- **范围限制**　由服务判断，不依赖界面推荐了什么。只接受以反斜杠结尾的完整目录、MSIX 包名目录，以及同一程序各版本目录的共同开头，如 `Viewer 5.6` 的 `Viewer `。后者由登记路径中的目录名推算，其他任意前缀都会被拒绝。多个程序共用的目录、可能同时命中共用目录的前缀、Windows 目录和 TunnelLatch 自身所在目录也会被拒绝，本机的系统目录按环境变量再核对一次。
- **迁移过的文件夹**　新建或扩大规则时，服务读取本机和所有已登录用户的 `User Shell Folders`、用户配置文件位置，以及 `TEMP` 和 OneDrive 的位置，拒绝包含其中任何一个的范围，目录联接按真实位置核对。服务没有自己的桌面用户，[SHGetKnownFolderPath](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath) 需要每个用户的令牌，所以直接读取它背后的设置。读取不完整，或有位置无法解析（如使用自定义环境变量）时拒绝扩大。未登录用户只核对默认位置。加载已保存的规则时不做此项检查，否则用户之后迁移文件夹会使服务无法启动。
- **合并**　一条规则的范围内不得有其他规则，否则一条规则可能放行另一条正在等待的程序。扩大范围时合并其中的规则，回环模式重置为严格，并重新等待目录内所有旧实例退出。
- **大小写**　所有路径比较都用 `RtlDowncaseUnicodeChar` 逐个 UTF-16 单元转换，与内核比较 App ID 的方式一致。Rust 的 `to_lowercase` 会改变 `İ` 的长度，也会按位置改写 `Σ`，得出的范围与内核不同。
- **MSIX 包名目录**　范围为 `WindowsApps\包名_`。这些目录只能由系统创建。包名不含下划线，所以 `Vendor.Tool2_` 不会命中 `Vendor.Tool_`。目录名末尾的发布者 ID 位于版本号之后，不能写入同一个区间。同一字段的多个条件按“或”组合，也不能再叠加一个后缀条件。因此规则不区分发布者，这不等于包族身份匹配。同名包只会被多限制，不会获得更宽的权限。没有使用 [FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-)，因为内部版本 20348 的 WFP 没有这个条件，而且它无法覆盖同一包中不带包身份运行的程序。按路径匹配也不需要读取其他进程的令牌。
- **没有采用的方案**　[AppId Tagging](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/AppIdTagging/design-create-appid-tagging-policies) 依赖独立部署的签名策略，标记缺失时没有同范围的兜底。监视目录后再补规则有时间差，不能保护首个连接。

`lab\Test-Updates.ps1` 和 GitHub Actions 在一次性的 Windows 主机上用真实 EXE、MSIX 包和连接验证以上行为。托管主机不能重启，冷启动阶段仍需按[实验室说明](lab/README.md)单独验证。

## TAP-Windows 识别

部分客户端在全局模式下提供独立 TAP 网络接口。不能凭协议名推断其他版本或客户端的网络拓扑。纯 WinINET、WinHTTP 或 SOCKS 代理没有可供本策略验证的独立下一跳。放行本机代理端口会把后续连接交给另一个进程，因此默认不添加回环许可，只由管理员按应用显式开启。

保留 ifType 53 的虚拟接口筛选。ifType 6 通常为以太网，只对非硬件、非过滤接口增加严格限定。使用 [CM_Get_Device_ID_ListW](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_device_id_listw) 按 tap0901 驱动服务枚举在场设备，禁止创建新设备节点。通过[设备软件键](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/opening-software-keys-for-all-devices-in-a-setup-class)只读核对 ComponentId 为 tap0901 或 root\\tap0901，NetCfgInstanceId 必须与 IP Helper 接口 GUID 唯一匹配。身份不符、缺失或重复时不接受该 TAP。此检查信任管理员和系统驱动，不能证明具体哪个进程持有 TAP。

TAP 要求同一 LUID 存在有效的 IPv4 默认路由或两条互补 /1。只有连接子网、单条 /1、另一个地址族或另一接口上的路由均不能满足。路由条目仅作为授权前提，更具体的直连路由仍由 WFP 的本地接口与下一跳条件限制。该模式暂不接纳分流 TAP。

两类接口均排除回环、已失效和 [MIB_IPPROTO_LOCAL 本地路由](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2)。仅剩系统自动生成的本地子网时不签发许可。TUN 仍支持显式分流路由，单独一条有效的非本地路由也可能满足条件。不能据此推断所有目标都走隧道或远端仍在响应。路由诊断还要求首选源地址在对应接口的可用地址集合内。

## 策略与生命周期

| 对象 | 生存期 | 策略 |
| --- | --- | --- |
| 私有 provider、sublayer | 持久，不绑定可停用的服务名 | 固定 GUID，验证所有权，清理不匹配时中止 |
| ALE_AUTH_CONNECT_V4/V6 | 开机和持久各一套 | 每应用低权重 BLOCK，无协议限制 |
| ALE_AUTH_RECV_ACCEPT_V4/V6 | 开机和持久各一套 | 拒绝新入站流，防止经入站创建的双向流绕行 |
| ALE_AUTH_CONNECT_V4 | 动态会话 | 同子层高权重软 PERMIT，须同时匹配 App ID、IP_LOCAL_INTERFACE、IP_NEXTHOP_INTERFACE，后两者为已验证 LUID |
| ALE_AUTH_CONNECT_V4、ALE_AUTH_RECV_ACCEPT_V4 | 独立的动态会话，仅限非严格模式的应用 | 同子层高权重软 PERMIT，须同时匹配 App ID、IS_LOOPBACK 标志和 127.0.0.0/8 地址，自定义模式另加端口 |

V1 的隧道许可只覆盖 IPv4 出站连接，包括 TCP、UDP、QUIC 等。IPv6 保留拒绝，构造过滤器时拒绝任何非 IPv4 出站层的隧道许可。服务仅订阅 IPv4 接口、路由和单播地址事件。通过 BFE 层元数据检查字段，缺少能力、验证失败或事务出错时保持关闭。软许可允许其他子层继续阻断。

`tlctl route` 用 [GetBestRoute2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2) 查询系统首选路由，不先指定接口，再核对返回的 LUID。它只提供查询时的快照，不参与授权。在线探针用 [IP_UNICAST_IF](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options) 约束自己的出站接口并绑定源地址。实测拦截必须另用未绑定的独立 EXE，避免将探针自身限制算成 WFP 的功劳。

按 [FWPM_FILTER0 的标志定义](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)，BOOTTIME 和 PERSISTENT 互斥。每个 App ID 分别写入四条开机拒绝、四条持久拒绝，只有运行期可以有动态许可。提交、恢复和卸载都[同时枚举开机及禁用对象](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter_enum_template0)。只忽略系统附加的 INDEXED 位。出现禁用位、外来对象或异常动作时中止事务。

按 App ID、层、生命周期计算差集，保留已经正确的规则，只新增缺项和删除多余项。发放许可前在同一写事务内逐项核对完整集合。缺项或重复都拒绝授权。离线 audit 分别显示两类数量，单凭计数不能断言策略完整。

动态会话保存本次 [FwpmFilterAdd0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0) 返回的许可 ID。每 45 秒复核和 `prepare` 启动检查时，在同一 [只读事务](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionbegin0) 内核对 provider、子层、全部开机及持久拒绝，以及当前会话的许可 ID、层、动作和标记。复核失败即释放动态会话，只尝试修复拒绝。修复成功后等待下一次验证，修复失败则服务报错退出。未授权且已启用时也会在复查时协调拒绝。普通状态查询不会触发写策略。

这项检查缩短了发现过期授权的时间，无法阻止管理员移除规则或 BFE 故障到下一次检查之间的流量。即使回读一致，也需要外部证据验证真实连接。动态许可的条件由构造器与集成测试验证，运行中按本次会话签发的 ID 识别。

1. 启动先读受限目录的配置、核对或补齐两类拒绝，注册 IP 接口、单播地址和路由事件，之后才允许授权。无配置或损坏时不得把它解释为空列表从而删除历史规则。
2. 变更时先撤销旧动态授权，再更新拒绝，再授权。持久和动态对象要求不同会话，不能跨会话假装一次原子提交。每个规则批次使用独立 WFP 事务，中间状态向拒绝方向收紧。配置切换先覆盖新增保护，再原子发布文件，再清除过时保护。崩溃可造成额外拒绝，重启按已提交配置协调。
3. 网络事件使旧检查版本失效。先关闭授权，延后 150 毫秒复验网络，期间仍可处理启用请求。提交前后检查代次。休眠撤权，唤醒重验。不缓存公网 IP。服务退出由 BFE 回收动态会话，拒绝规则保留。停止界面不得清理规则。
4. 只有显式停用、删除应用或管理员独立清理能解除相应保护。离线工具须在服务停止时运行，恢复只建拒绝。删除按 provider、子层和标识限制，异常对象导致整笔回滚。

### 本机回环

每个 App ID 有一个回环模式，保存在 `apps` 的可选字段 `loopback` 中，取值为 `compatible` 或逗号分隔的端口。默认的严格模式不写入配置，因此未使用此功能的配置仍可由 0.2.1 读取。已使用时旧版会拒绝加载并保持阻断。

- **条件**　CONNECT_V4 要求 [FWP_CONDITION_FLAG_IS_LOOPBACK](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-flags-) 且远端地址属于 127.0.0.0/8。RECV_ACCEPT_V4 另要求本地地址属于 127.0.0.0/8。只看标志会放行本机的局域网地址，只看地址则依赖路由表没有把 127/8 指向别处，所以两者都要匹配。
- **端口**　登记的端口始终指监听方。出站匹配远端端口，入站匹配本地端口。同一字段的多个条件在 WFP 中按“或”组合，因此每个端口单独建立过滤器，不在一条过滤器中重复字段。
- **生命周期**　回环许可使用独立的动态会话，网络、路由和休眠事件不会撤销它。停用保护、配置变更、程序身份变化、复核失败和服务退出会撤销。旧实例未退出的程序和身份未确认的分组不签发。提交失败只影响回环，隧道授权照常进行。
- **复核**　两个会话互相可见。核对任何一个会话时都传入两者的许可 ID 和所属层，其他动态许可一律视为异常，此时同时撤销两者并只修复拒绝。
- **修改模式**　只改变回环模式时保留隧道会话，避免中断现有的远程连接。所有应用的回环许可在同一会话中，修改任一应用都会整体重新签发，其他应用的回环连接可能短暂受影响。

接受回环入站是有意的取舍。受保护的主程序连接受保护的子程序时，接受方由自己的 App ID 分类，只放行出站仍会被拒绝。

此许可无法限制对方进程的行为。本机代理、端口转发和其他服务会以自己的身份转发流量。自定义端口只能缩小范围，不能识别端口后面的程序。

### 启用边界

从关闭切到开启时，先为已保存的 App ID 提交拒绝，再读文件核对身份。首次启用或新增路径在拒绝提交后记录 Windows FILETIME 到该项的 `blocked_at`，同策略一起落盘。修改网卡或重复添加不重置时间，停用时清除。进程创建时间不晚于该时间的同路径实例仍在运行时，保留该 EXE 的全部拒绝，跳过它的许可。目录范围检查目录内的所有映像，不限文件名。判断依据是进程启动时的映像路径和当前路径，任一属于规则就要等待，不参考目录中现有的文件。更新程序把运行中的文件改名、移走或换成新文件，都不会提前结束等待。短路径启动的实例见下一段。无法打开的进程改用 `NtQuerySystemInformation` 按 PID 查询启动路径，只有确认属于其他程序时才排除。[这个接口](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)可能随系统版本变化，因此只接受完整的 `\Device\卷\…\文件名`，且文件名必须与进程快照中的一致。查询失败、空路径、长度异常或格式不符都视为未知，按旧实例处理。`Registry`、`Secure System` 和内存压缩没有映像文件，按名称和父进程 PID 4 识别，不参与查询。

进程会一直保留启动时使用的 8.3 短名称，过滤器比较的却是长名称。文件或文件夹改名、移走后，Windows 会把同一短名称分给别的文件，所以短名称现在指向谁，不能说明旧进程是谁。因此只在能证明名称从进程启动后没有换过主人时，才采信它对应的长名称。NTFS 在任何一个长、短名称增减时，都会更新该文件或文件夹自身和上级文件夹的更改时间（`ChangeTime`）。证明有两种：

- **从卷根往下**　只看各级上级文件夹的更改时间，都早于进程创建时间才算。文件和文件夹自身的时间不算，因为复制出来的副本会带上原来的时间。
- **从文件往上**　先确认这个路径现在指向的就是该进程正在运行的文件，不是副本或占用者。这时文件自身的时间可信：它没有被移动过，所在的文件夹就没有被换过，再逐级往上。自身或上级的更改时间有一个早于进程创建时间即可，遇到都不满足的一级就停止。

创建时间晚于进程的文件和文件夹一律不采信。读取前后各核对一次，途中被换掉也不会误采信。

“是否同一个文件”由 `NtQueryInformationProcess` 的 `ProcessImageFileMapping` 回答。它与进程内核对象中的映像比较，不看路径和名称，文件移走、复制、改时间都骗不过它。这个信息类没有公开文档，所以只接受“是”和“否”两种已知结果，其他结果都视为未知。使用前先用自身的 EXE 和 `ntdll.dll` 检验一次，结果不对就完全不用。打不开的进程也视为未知，只用第一种证明。

服务按 PID 加创建时间记住已采信的名称，之后文件怎样变化都不再改变。PID 被新进程复用时重新核对。

无法采信时，只有短名称在形式上可能属于规则中的名称（开头字母、校验和、扩展名都符合 Windows 的生成方式）才保持等待，形式不符的进程不影响这条规则。进程监控用同样的方法还原当前路径和启动路径。当前路径不属于任何应用，而启动路径属于或可能属于某个应用时，不显示该进程，把应用显示为状态未知，也不能结束该进程，以免结束错程序。

这种判断的边界：

- 服务开始核对前就已换过名称的实例，只能判为“可能是”。其他从短路径启动的程序，如果短名称形式相符，它所在的文件夹又已改名或移走，会被一并等待，直到它退出或电脑重启。
- 只认 NTFS 本地卷。其他文件系统和网络位置一律视为无法采信。
- 依赖系统时钟和更改时间。如果服务此前没有见过该实例，而时钟在进程启动后被调回，或有程序在移动、改名后又把上级文件夹（或正在运行的文件自身）的更改时间改回旧值，可能误判。文件已不在原路径时，文件名这一级不受影响。
- 管理员手工指定的短名称不符合生成方式，文件改名后只有服务此前见过的实例能继续识别。

WSL 2 和 Hyper-V 的虚拟机内存显示为 `vmmemWSL`、`vmmem` 等进程，由内核创建，从未由文件启动，也不可能是应用的旧实例。识别时不看名称，要求同时满足两点：[QueryFullProcessImageNameW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew) 查询成功，但返回的不是路径，[ProcessBasicInformation](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess) 确认没有进程环境块。由文件启动的程序两点都不满足，把 EXE 改名为 `vmmemWSL` 也一样。WSL 1 中的 Linux 程序没有环境块，但有文件路径，仍按路径判断。任一查询失败、返回空名称或长度不符时保持阻断，并在状态中列出该进程。虚拟机内的程序不归本工具保护。状态中列出占用的进程名和 PID。其他路径仍可按接口授权。仅有待退出路径时每 4 秒复核进程，旧实例退出后重新验证授权。服务重启时按保存的时间重建等待集合。Windows 重启后，持久拒绝从开机起就已生效，不存在更早的实例，服务首次启动时将保存的时间清零，避免重启前后的时钟误差造成误判。是否首次启动由服务注册表项下的易失子项判断，它随系统重启消失。

快照的 `waiting` 是 `paths` 的零基索引，`waiting_note` 说明具体进程。`scopes` 与 `paths` 按索引对应，空字符串表示精确路径。`granted` 表示存在有效授权，`waiting` 中的 EXE 没有许可。界面和 `prepare` 都会检查目标及其保存的子程序组。运行中加入之前的连接无法追溯保护。[ALE 重授权](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)不保证收回已经离开协议栈的数据。点击、服务收到命令、WFP 提交是三个不同的时刻。首次连接需要保护时，必须等规则就绪后再启动。时间比较依赖系统时钟，进程快照不能证明曾经退出的进程没有发过包。

### 程序身份变化

在启动、配置变更、网络事件及低频复核时，按规范路径[重新取得 WFP App ID](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)。若规范路径相同而 ID 已变，在配置记录的拒绝集合中加入本次解析出的新 ID。身份未确认的程序不授权，它所在分组的主程序和子程序也一并阻断，因为更新后的子程序可能已换到未受保护的新路径。其他应用不受影响，状态显示首个问题。已保存的 ID 不因文件暂时不存在而丢失。无法解析或路径重定向时只保证请求拒绝配置中记录的身份，不自动将另一路径的 EXE 纳入策略。额外发现的 ID 不写入配置，下一次检查按当时解析结果协调。

这项检查无法覆盖路径变动到重新解析之间的时间，也无法追踪管理员移动、复制程序或替换卷的所有情况。需在程序未运行时确认新路径，检查新策略后再启动。多进程程序应包含实际持有套接字的每个 EXE。

## 必须用实测回答的问题

[ALE 对流授权](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)，不提供逐包的应用身份与出口联合检查。策略改变会在受影响的流下一个包触发重授权，返回方向可能没有下一跳字段，严格拒绝可能打断正常连接。路由切换与事件到达有时间差，不能假设所有已建立流会同步重新分类。特别检查绑定源地址、弱主机、接口复用、UDP 迁移和 QUIC。实测泄漏即停止发布，重新评估能力边界。

[WFP 启动流程](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation)描述了自 TCP/IP 驱动启动起的开机策略以及 BFE 初始化时与持久策略的原子交接。已验证规则出现在开机策略导出中。仍需验证目标 App ID 在真实冷启动中可匹配、BFE 恢复后规则有效，以及独立网关没有收到直连包。BFE 运行中发生故障是单独场景。

重启行为仍有文档差异。[WFP 对象管理](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)将未绑定服务名列为加载持久对象的条件之一，[FWPM_PROVIDER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_provider0) 对禁用标志的描述则包含未绑定服务名的情形。不能从用户态服务重启测试推断 BFE 重启结果。实测需在 TunnelLatch 服务重新写入规则前检查 provider 和 filter 禁用位，并结合独立网关抓包。

## 服务恢复与安装

- **原地更新**　自 0.2.5 起，安装、升级和卸载脚本共用全局命名互斥体，退出时释放。仅允许从 0.2.5 及以上版本原地更新。登记版本和中断事务的备份版本都要通过检查，防止恢复不使用该锁的旧卸载器。安装程序发现自己登记过的安装时，核对服务路径、版本、上级目录和配置文件的权限，任一项不符就在修改前拒绝。新文件先复制到安装目录下受保护的 `setup-new` 并核对哈希，然后才关闭界面、停止服务。停止期间持久拒绝保留，动态许可由 BFE 回收，所以只会断网，不会放行。先将原版本号写入备份并刷盘，连同配置快照一起改名为 `setup-old`，之后才移入旧文件。回滚先恢复程序文件，再恢复并刷写登记版本号，最后移走备份目录。当前操作失败时同时恢复配置，断电重试时保留重启后的配置。服务启动并通过状态检查后，将 `setup-old` 改名为 `setup-done` 作为提交，之后的残留不会再被恢复。断电留下的 `setup-old` 由下次运行先放回再更新。
- **异常恢复**　安装器在服务首次启动成功后设置 [SCM 恢复操作](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw)，间隔为 5 秒、30 秒、120 秒，最后一项重复执行，3600 秒无故障后清零。同时启用 [FailureActionsOnNonCrashFailures](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag)，覆盖服务报告错误后自行停止的情况。收到停止或关机请求后，即使收尾出错也以成功状态退出，避免 SCM 重启后与卸载程序争用。
- **停止服务**　崩溃后的重启可能已经排队，单独停止服务不能取消它。卸载和回滚先将启动类型设为禁用。清理规则失败时恢复为自动，使重启系统后仍由服务管理规则。
- **目录权限**　安装目录和新建的上级目录在创建时就带有受保护的 ACL，避免先创建后收紧的间隙。受保护路径下的空目录会删除后重建，使此前打开的句柄失效。系统盘上权限过宽的父目录下可使用已有空目录，发布联接前再次核对路径并仅非递归删除空目录。服务始终从受保护的实际目录运行。已有的上级目录不得允许 SYSTEM、Administrators、TrustedInstaller 以外的主体删除、替换子项或修改权限。安装账户的 SID 同样不可信，因为 UAC 下该账户的普通权限进程持有相同 SID。[OWNER RIGHTS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers) 项限制文件所有者隐含的改权能力。
- **回滚**　撤销步骤各自独立，逐项执行并汇总失败。移除服务是必要步骤，失败时停止回滚并保留文件和卸载入口。
- **卸载**　顺序为停服、清理并核对规则、删除服务、写入 `uninstall.state`、删除程序和登记项、最后删除恢复工具与卸载入口。各步骤可以重复执行。只有状态文件存在且服务已移除时，才允许在缺少恢复工具的情况下继续。

## 控制面

本地 Named Pipe 禁止远程客户端，首实例保护和显式 DACL 仅放行管理员与 SYSTEM。管道名位于 `ProtectedPrefix\Administrators` 之下，普通权限进程不能抢先占用名称来阻止服务启动。命令限长、串行修改，无通用执行或任意文件写入。服务线程拥有 WFP 句柄，管道阻塞不能妨碍撤权。配置 TOML 与日志置于管理员可写目录。中文 egui/tray-icon 客户端与服务分进程。状态分清已配置、拒绝生效、授权已提交和通信失败，严禁把策略状态当成抓包结果。

`status` 和 `snapshot` 使用独立的只读管道。`prepare` 会重新验证授权，仍走管理管道。两个端点各有一个监听线程，均由同一策略线程按顺序处理。客户端发起请求、服务端接受连接后各自计时，管道读写和服务端等待回复共用各自的 5 秒期限。超时取消未完成的 I/O，丢弃过期排队命令。已开始的策略提交会继续完成，调用方需刷新核对结果，不能自动重放。安装目录的 log 子目录存放安装、服务和界面日志。服务和界面日志各自按 4 MiB 轮转，各保留一份历史文件。

### 桌面客户端

- 管理员界面通过 `snapshot` 读取结构化 TOML 状态，断连显示未知。进程列表读取失败，或同名进程因权限等原因无法打开时，运行状态显示为未知，不显示未运行。快照后已退出的 PID 除外。网络通知在 150 毫秒内合并，最多排队一次。进程归属和应用配置未变时复用进程列表，每 4 秒完整核对。用户操作按顺序立即处理并触发完整刷新。界面刷新周期不参与内核过滤。移除按路径执行，可避免列表编号变化导致误删。
- 界面颜色、标题栏图标和托盘图标都由 `Report::tone` 决定，不各自判断。只有已授权且没有 `waiting` 和 `unconfirmed` 程序时才是绿色。托盘图标更新失败会在下次收到状态时重试。Windows 不会重绘隐藏的窗口，所以状态、托盘图标、显示窗口和退出都由一个消息窗口驱动，不依赖界面绘制。界面库（eframe 0.33）请求重绘后会一直轮询到窗口绘制完成，窗口隐藏时会因此占满一个核心，所以 `runner.rs` 把轮询改为等待窗口消息。可见窗口的重绘本身就是消息，不受影响。以这种方式运行时，eframe 只把启动失败的原因写入日志，也由 `runner.rs` 取出并提示。eframe 0.34 起只在窗口可见时轮询，升级后应重新评估这一处理。可见窗口在硬件渲染时跟随显示器刷新，失去焦点后采样检查遮挡情况，最小化或收起到托盘时暂停。保护列表的主程序和子程序控件按完整路径和操作类型分配 ID，滚动跳过不可见行时焦点不会转移到其他程序。关闭动态效果后，颜色、开关和弹窗的过渡也在当帧完成。网卡读取失败时界面显示状态未知，不当作网卡断开或移除。
- 界面不保留字体文件的副本。微软雅黑等五个字体文件共约 37 MB，以前读入内存后，界面库还会再复制一份。现在只读映射系统字体文件，不占用进程的专用内存，用到的部分由 Windows 按需读取，并与其他程序共享。映射期间文件不允许改写，仍可改名，不影响 Windows 更新字体。Direct3D 的描述符在启动时一次性预留，图形库（wgpu）默认 100 万个，在没有显卡的电脑上占 61 MB，界面把它降到 16384 个。每张图片占两个，界面最多同时显示几百个程序图标。窗口的底色由每帧开始时的清屏完成，页面不再重复填充。没有显卡时画面由处理器绘制，较慢的处理器填满一次窗口约需 0.3 秒处理器时间。
- 托盘菜单、托盘图标和再次启动程序都向这个消息窗口发送同一个“显示”请求，由界面自己用保存的窗口句柄显示。Windows 拒绝切换焦点时，窗口仍会置于其他窗口之上，但不强占焦点。界面库（winit）另外记着窗口是否可见，和实际不一致时会忽略隐藏请求，因此显示后要同步它的状态，关闭时先置为可见再隐藏。再次启动时按文件的实际位置认出正在运行的界面，从安装时自选的目录（目录联接）或映射盘符启动也一样。两个实例几乎同时启动时，用按文件位置命名的互斥体区分先后，后启动的等对方就绪后请它显示窗口再退出。同名对象被其他程序占用时，最多等待 15 秒后照常打开。
- 进程选择器只在打开或手动刷新时枚举当前 Windows 会话中可查询路径的 EXE。按完整路径合并同一 EXE 的全部实例，只保留有可见应用窗口的组，过滤 Windows 目录和常见系统组件。无窗口程序可手动选择 EXE。搜索和筛选在本地完成，服务只收到用户选定的路径。服务仍然规范化路径并取得 WFP App ID。PID 不参与授权，界面显示的名称仅作提示。
- 程序图标由一个后台线程按需读取，只读本机固定磁盘，按路径缓存，逻辑在 `gui/src/app_icon.rs`。规则保存的是添加时的路径，更新后那个文件可能已被删除。规则覆盖目录时，改为读取同一范围内最新的同名程序，与启动按钮使用同一个查找函数。MSIX 应用按包系列名找到桌面用户当前安装的版本，依次尝试它在开始菜单中的图标、程序文件的图标和包清单中的图片。界面以另一个管理员账户运行时看不到开始菜单中的图标，由后两项补上。图标只用于显示，不影响规则和授权。
- 图标读取失败时先显示占位图，2 秒后重试，间隔逐次加倍，最长约 4 分钟。列表中出现新的程序文件时立即重试，这通常表示更新已经完成。窗口隐藏时不重试。缓存只保留保护列表、正在运行的相关进程和当前弹窗需要的图标，上限由保护列表和进程数量决定。更新后正在运行的是新路径，它和规则中的旧路径都会保留。进程列表读取失败时不清理。
- 服务只依赖 BFE。授权、复核和撤销均通过 WFP 动态会话完成。服务不自动学习子程序路径。界面和服务随安装包一起更新，快照的所有字段都必须存在。版本不一致时界面整体拒绝，不按缺少的功能逐项降级。
- 进程监控通过 `add-children 主程序|子程序[|子程序…]` 提交路径，界面每次只提交一个。允许跨目录和跨本地固定磁盘。服务核对主程序仍在列表且是分组根，按不区分大小写的完整路径跳过已有项和批内重复项，再检查容量、解析新路径、检查重定向和重复身份。共享路径只归首次加入的主程序所有。每个子程序都以独立 App ID 写入 `apps`，`families` 保存分组。两者随同一次配置提交生效。界面回读快照核对路径和归属。
- `loopback 模式 路径[|路径…]` 设置一个或多个已登记 EXE 的回环模式，整批提交。快照的 `loopback` 与 `paths` 按索引对应。
- `remove-path` 可单独移除子程序。`remove-family` 传入主程序和确认过的全部子程序路径，成员发生变化时拒绝操作。按编号或路径只移除主程序时，保留其余路径为独立项。批量命令用 Win32 文件名不允许的 `|` 分隔路径，上限 48 KiB，普通命令上限 8192 字节。配置最多 128 个 EXE，添加时同时校验序列化后的快照长度。
- 启动前通过 `prepare` 复查应用和当前授权，交给[资源管理器](https://devblogs.microsoft.com/oldnewthing/20131118-00/?p=2643/)启动，服务没有执行程序的接口。复查与创建进程不是原子操作。监控根据路径及父子 PID 与创建时间查找可见的子进程。监控按已配置的完整路径折叠，优先显示同路径中没有同路径父进程、且创建最早的实例。未纳入的子进程归最近的已配置祖先进程，共享子程序的实例按运行中的主程序分组，独立启动或主程序退出后回到保存的分组，独立登记的其他 EXE 单独成组。分组不改变保护范围。已退出父进程、瞬时进程、访问受限进程可能缺失。结束进程和停止服务见「进程与服务管理」。
- MSIX 应用的文件不能直接启动，否则会失去应用包身份。界面从规则路径 `WindowsApps\名称_版本_架构_资源_发布者标识` 得到包系列名，它在更新前后不变。再查出桌面（资源管理器）所属的用户，用 [PackageManager](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.findpackagesforuser) 取得该用户当前安装的版本。界面可能以另一个管理员账户运行，所以不能查询界面自己的账户。
- 可以启动的入口以该用户的资源管理器为准，即 `shell:AppsFolder` 中[包系列名](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/package-identity-overview)完全相同的 [AUMID](https://learn.microsoft.com/en-us/windows/win32/shell/appids)，名称也取自那里。WinRT 的 `GetAppListEntries` 只认识界面自己账户的包，在实测中对另一个用户的包返回空列表或错误。包清单中设为不显示的入口（`AppListEntry="none"`）不在列表里，但它的 AUMID 仍然可以解析和启动，所以只核对 AUMID 是否有效并不够。清单只用来查出每个入口启动哪个程序。
- 每个入口都要满足：程序文件确实存在，按实际位置在包名目录和规则的范围内，并已获得授权。开始菜单中只有一个入口时，满足条件就启动。有多个时总是由用户选择，不满足条件的入口显示原因、不能点击。规则登记的是哪个程序、入口的先后顺序都不影响选择，也不预先选中任何一个。用户选定后从头核对一遍，入口在此期间消失就不启动。图标用 `IShellItemImageFactory` 读取，只用于显示。界面账户看不到桌面用户的图标时，显示程序文件的图标。
- AUMID 对所有版本都一样，启动的是打开那一刻安装的版本，更新可能正好在检查之后完成。因此只有规则覆盖包名目录（`WindowsApps\名称_`）时才允许从界面启动，之后装上的版本从第一个连接起就在范围内。只保护一个文件的规则，即使当前版本匹配也不启动，提示先扩大范围或从开始菜单打开。该用户只有一个匹配的包且状态正常时才继续。最后由资源管理器打开 `shell:AppsFolder\AUMID`，新进程属于桌面用户。任何一项不满足都不启动，并说明原因。
- 后台服务随系统启动。安装器与发布版界面声明 `requireAdministrator`。安装向导和界面共用安装账户的 `TunnelLatch UI` 登录任务，默认禁用，开启后以最高权限执行 `TunnelLatch.exe --tray`。界面主题和关闭偏好存放在当前账户的 `HKCU\Software\TunnelLatch`。
- 策略中的可选 `source` 只接受所选网卡拥有的本机 IPv4。固定时检查地址仍然可用，并在 CONNECT_V4 许可上增加 [FWPM_CONDITION_IP_LOCAL_ADDRESS](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-) 的 UINT32 等值约束。跟随时保留两个接口条件，不固定源地址。两种模式均不会为程序改写路由或主动绑定套接字。网卡有多个 IPv4 时，跟随模式的界面显示首个候选地址，实际源地址由 Windows 选择。

### 进程与服务管理

进程监控只显示已登记的应用和它们启动的进程，不列出电脑上的其他程序。每 4 秒随完整核对读取 CPU、专用内存、会话和承载的服务。只有这些数字变化时，其他页面不重绘。列表只是提示，用户确认后全部重新核对。逻辑在 `gui/src/tasks.rs`。

每个进程标出所属的应用和依据，逻辑在 `gui/src/owner.rs`。依据按顺序为：完整路径与登记的主程序相同，由属于该应用的进程启动，路径已登记为它的子程序，或位于它的保护范围内。多个应用共用的程序归启动它的应用，找不到时才归登记它的应用。沿父子关系查找时，父进程必须仍在运行且创建时间更早，遇到 Windows 系统进程就停止。查不到时显示「归属未知」。它与下面第 2 步使用同样的事实，所以归属未知的进程总是不能结束。这些信息只用于显示，不影响分组、规则和授权。

展开和收起应用的动画为 150 毫秒，只在这段时间内请求重绘。行的位置不变，只逐步露出，看不见的部分不绘制也不响应点击。关闭动态效果后在当帧完成。

1. 向后台服务重新取得保护列表。打开进程并一直持有句柄，在此期间 Windows 不会把这个 PID 分给别的进程。核对创建时间和完整路径与用户看到的一致。
2. 重新枚举进程，确认它在保护范围内，或能沿父子关系追溯到在保护范围内的进程。父进程的创建时间必须早于子进程。经过资源管理器、`svchost.exe` 等系统进程的关系不算，它们会启动任何程序。父进程已退出、无法追溯的进程不能结束。
3. 从[服务管理器](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-enumservicesstatusexw)读取每个进程承载的服务。没有服务、也不是由服务管理器启动的是普通进程，只结束这一个实例。
4. 恰好承载一个服务，且服务类型为独占进程时，用 [ControlService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-controlservice) 请求正常停止。界面和用户确认时显示的服务必须一致，不会把停止服务变成结束进程，也不会反过来。

| 情况 | 处理 |
| --- | --- |
| [关键进程](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-isprocesscritical)、Windows 目录中的系统进程、Windows 自带程序承载的服务 | 拒绝 |
| TunnelLatch 界面自身和后台服务 | 拒绝 |
| 共享进程（服务类型为共享，或承载多个服务），即使当前只剩一个服务 | 拒绝，列出服务名 |
| 由服务管理器启动，但服务列表中没有它承载的服务 | 拒绝。服务可能正在启动或已停止，也可能仍在运行但不允许当前账户查询，[Windows 会直接略过这类服务](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-enumservicesstatusexw#remarks)，不报告错误 |
| 受 Windows [进程保护](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_protection_level_information)（PPL）的进程 | 拒绝，说明管理员也不能结束 |
| 其他已登录用户桌面中的进程 | 拒绝，提示切换用户 |
| 服务列表、会话、关键进程标志中任何一项读取失败 | 拒绝 |
| 有正在运行的服务依赖它 | 不做更改，列出这些服务 |
| 服务不接受停止请求，或正在切换状态 | 不做更改 |
| 服务 20 秒内没有停止 | 说明仍在停止，不强制结束 |
| 服务收到停止请求后直接退出，没有答复 | 核对服务已停止、进程已退出后，按停止成功报告，并列出错误代码 |
| 核对后、发送停止请求前，服务更换了进程、停止或改变状态 | 不发送请求 |
| 停止后服务由另一个进程运行 | 说明新的 PID 和可能的原因，不再次停止 |

核对依赖需要时间，服务可能在此期间更换进程。因此发送停止请求前，再次核对 PID、服务类型、状态、是否接受停止，以及原进程是否仍在运行，任何一项变化都不发送。原进程的句柄一直打开，它的 PID 不会分给别的进程，所以 PID 相同就是同一个进程。

[ControlService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-controlservice) 只接受服务，不能指定进程，Windows 也没有把停止请求绑定到某个 PID 的接口。最后一次核对和这次调用之间仍有极短的间隔，如果服务恰好在此时更换进程，收到请求的是同一个服务的新进程。不会影响其他服务，也不会强制结束。依赖关系没有这个问题，有运行中的服务依赖它时，服务管理器自己会拒绝停止。

停止后核对服务状态和原进程是否退出，再报告结果。不修改启动类型、恢复设置和依赖关系。等待服务停止时使用单独的线程，保护状态照常刷新。

界面以管理员身份运行，但进程自身的权限设置可以把管理员排除在外。LocalService、NetworkService 和服务专用账户的进程默认只允许管理员读取基本信息，不允许等待或结束。有些程序会进一步收紧，连路径、创建时间和会话都读不到。任务管理器借助 [SeDebugPrivilege](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants) 处理这些进程。管理员令牌带有这项权限，但从桌面启动的程序默认没有启用它。

- 读取进程列表、用量和身份时，为当前线程临时启用，读完立即恢复。账户没有这项权限时照常读取，读不到的进程显示为未知。
- 核对和结束进程时先直接打开，只在被拒绝后才临时启用并重试，打开后立即恢复。结束的对象始终是上面核对过的那个实例。
- 它不影响 Windows 的进程保护，停止服务时也不使用。服务的权限设置不允许管理员停止时，不绕过。

权限不足时分别说明：没有以管理员身份运行、账户没有这项权限，或者 Windows、安全软件或它自身的设置不允许。PID 已属于另一个进程、程序文件与所选的不同，以及服务不接受停止请求，也各有单独的提示。

Windows PowerShell 会启用这项权限，并传给它启动的程序。测试先关闭它，权限才与从桌面打开的界面一致。

## 参考实现与许可

仅参考设计，独立实现。以下为阅读时的源码版本，未拷贝第三方实现。

- Lee-xeo 的 gate.go（MIT，提交 0d9c296b08f0f4eed58ac7aa454a6b8ef7b18fe3）以及同目录 gate_proxy.go、gate_watch_test.go、egress_close_test.go。借鉴关闭起步、代次、配置变化撤权和过期检查。原项目持有代理连接，能主动关闭并取消未完成连接。此处授权受 BFE 会话约束，撤销依赖 ALE 重授权，不能等同于直接关闭套接字。
- Windows 隧道防火墙的 tunnel/firewall（MIT，提交 6ece77bc487c8aa697e3c092197621c4f3e5ccb8）对象与事务、LUID 匹配。这里限制到应用且只把许可放入动态会话。
- [simplewall](https://github.com/henrypp/simplewall/blob/6847c5ce15d7f53d5c17414edcb145a345f32325/src/wfp.c)（GPLv3 系列）持久策略与双栈层选择。[wfp-lock](https://github.com/fmuecke/wfp-lock/blob/d4af20d86896f270684e33d1a81fc17c2283dce6/src/wfp_lock.cpp)（GPL-3.0-or-later）对象归属检查和独立流量测试。
- bazhin 的 src/block.rs（Apache-2.0，提交 1e9eb457557206e0717134fc18a45ecc8324565a）App ID 与集合协调。这里使用持续拒绝和系统事件。
- [windows-rs](https://github.com/microsoft/windows-rs/blob/11519b97d9a1700ce93f93ac538d5f2e70fa4a57/crates/libs/windows/src/Windows/Win32/NetworkManagement/WindowsFilteringPlatform/mod.rs)（MIT 或 Apache-2.0）生成绑定及指针生命周期。实际依赖以 Cargo.lock 为准。
- [Argus](https://github.com/Ray-lea/Argus)（AGPL-3.0）进程监控的交互方式，包括按应用和启动关系查看、搜索、按占用排序、详情、快捷键，以及在同一列表中管理进程和服务。只参考公开的功能介绍，没有阅读或使用它的代码和素材。

### 依赖的许可证

本项目自有代码采用 AGPL-3.0-only。依赖的 Rust 包只使用 MIT、Apache-2.0、BSD-2-Clause、BSD-3-Clause、ISC、Zlib、BSL-1.0、Unicode-3.0、CC0-1.0、Unlicense 和 0BSD，都是宽松许可证，可以用于 AGPL-3.0 的程序，原有的版权和许可声明保留在 `THIRD_PARTY.txt` 中。其中 Apache-2.0 只与第 3 版的 GPL 和 AGPL 兼容。`Build-Release.ps1` 遇到名单以外的许可证会停止，需要先核对是否兼容。字体和图标字体读取自 Windows，不随程序分发。

`THIRD_PARTY.txt` 还包含另外两项的声明。Rust 标准库链接在程序中，声明取自构建所用工具链的 `COPYRIGHT-library.html` 和许可文件。安装包的外壳由 NSIS 生成，只负责解压和运行安装脚本，与 TunnelLatch 是相互独立的程序，声明取自构建所用的 NSIS，并写明对应版本的源码地址。其中的 LZMA 模块采用 CPL-1.0，[NSIS 许可的最后一节](https://nsis.sourceforge.io/Docs/AppendixI.html)允许其他代码与它链接而不受 CPL 约束。ZIP 的 `licenses` 目录附有这些文件的原件。

## Microsoft 依据

[分层可用条件](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)与[接口条件语义](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-identifiers)用于选择出口字段。[ALE 重授权](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)界定存量连接风险。[对象生命周期](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)与[过滤仲裁](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)决定策略拆分。[路由通知](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/notifyroutechange2)与[管道安全](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)用于服务设计。
