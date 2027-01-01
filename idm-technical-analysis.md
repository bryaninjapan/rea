# Internet Download Manager（IDM）全链路深度技术分析报告

> [!NOTE]
> 本报告基于 REA（`7.1.0`）与 Ghidra `12.2` 对本地 [Internet Download Manager](<file:///C:/Program%20Files%20(x86)/Internet%20Download%20Manager>) 安装目录的静态分析、反编译与源码拆解完成，所有结论均来自工具直接观测。

---

## 1. 全链路架构总览（含内核 WFP 重定向与双工控制面）

深度拆解 `idmwfp64.sys`、`IDMNetMon64.dll`、`IDMMsgHost.exe` 与 `IDMGCExt.crx` 后，确认 IDM 并非简单的“浏览器扩展 + 下载器”，而是一套**内核态连接重定向 + 用户态 HTTP/WebSocket 代理与媒体解析中心 + 原生桌面渲染 + 自研多协议下载内核**的四层联动系统：

```mermaid
flowchart TB
  subgraph Browser["浏览器 (Chrome / Edge / Firefox)"]
    DocJS["document.js\nHook XHR/Fetch 注入 Accept 标记"]
    ContentJS["content.js\nDOM 扫描 + ROT13 站点特征 + 坐标测量"]
    BgJS["background.js (MV3)\nwebRequest / downloads / MSG# 协议编解码"]
    DocJS --> ContentJS --> BgJS
  end

  subgraph Kernel["Windows 内核层 (idmwfp64.sys)"]
    WFP["\\Device\\IDMWFP (fwpkclnt.sys)\nALE Connect 重定向 + Stream 流量检查\n注入 X-IDM-ProcessId / 兼容 KAVCONN_ID"]
  end

  subgraph NetMon["用户态监控中心 (IDMNetMon64.dll)"]
    WS["内置 WebSocket 服务端\nws://127.0.0.1:1001\n(plugin.v3.internetdownloadmanager.com)"]
    PipeSrv["命名管道服务端\n\\\\.\\pipe\\IDMNetworkMonitor.<SessionId>"]
    Panel["原生悬浮按钮控制器\nIDM_Download_Panel_controller2_class\nCreateIDMButton3"]
    Intercept["HTTP/流媒体嗅探引擎\n返回 HTTP/1.0 204 IDM 接管响应"]
  end

  subgraph HostBridge["Native Messaging 桥 (IDMMsgHost.exe)"]
    MsgHost["stdio (4B len + JSON string)\n<-> Overlapped Pipe (MSG#)"]
  end

  subgraph Core["主程序核心 (IDMan.exe, PE32 x86)"]
    Proto["自研协议栈: HTTP / FTP / MMS / RTMP(AMF3) / SOCKS"]
    Seg["分段与队列: CDownloadSession / CDownloadQueue / CSpeedLimiter"]
    Media["内置媒体引擎: CM3UParser / CMp4DashReader / CSidxParser / CTSAVMixer"]
    Spider["站点爬虫: CIDMSpiderDlg / CLinksInJavaParser"]
    DB["自研存储: CDBMainArray / CDBIndexArray / IDMFType.dat"]
  end

  BgJS -->|"1. 优先 WebSocket"| WS
  BgJS -->|"2. 回退 Native Messaging"| MsgHost --> PipeSrv
  WFP -->|"FwpsRedirectHandleCreate0\nRedirectAddr / RedirectPort"| Intercept
  Intercept <-->|"MSG# type=12 跨进程关联 Tab/Cookie"| BgJS
  Panel -->|"MSG# type=10 桌面原生绘制"| Browser
  NetMon --> Core
  Core --> Media
  Core --> Seg
```

---

## 2. 内核驱动与用户态监控中心（`idmwfp64.sys` + `IDMNetMon64.dll`）

### 2.1 `idmwfp64.sys`（Ghidra `12.2`：465 个函数、474 个字符串）

- **设备与权限**：注册 `\Device\IDMWFP` 与 `\DosDevices\IDMWFP`，SDDL 为 `D:P(A;;GA;;;AU)`（允许已认证用户访问），导出进程创建通知回调 `PsSetCreateProcessNotifyRoutineEx` 与 `SeLocateProcessImageName`。
- **WFP 连接重定向**：调用 `fwpkclnt.sys` 的 `FwpsCalloutRegister1`、`FwpsRedirectHandleCreate0`、`FwpsAcquireWritableLayerDataPointer0`、`FwpsApplyModifiedLayerData0`，读取配置 `RedirectAddr` / `RedirectPort`，在内核层将目标连接重定向至用户态监控器并注入 `X-IDM-ProcessId:`。
- **内核态特征识别**：内含 HTTP/流媒体特征串（`HTTP/`、`Range`、`Content-Disposition`、`/f4m/`、`IISMS/`、`Seg1-Frag1`、`/videoplayback?`、RTMP `connect`/`tcUrl`/`swfUrl`）以及 `127.0.0.1:1001` / `0.1.0.1:1001`、`websocket`，同时保留了与卡巴斯基流扫描的兼容标记（`KAVCONN_ID`、`KAVSEND <`）。

### 2.2 `IDMNetMon64.dll`（Ghidra `12.2`：1,042 个函数、1,110 个字符串）

`IDMNetMon64.dll` 才是 IDM 网络捕获与浏览器协同的**实际控制中心**：

- **双服务端**：
  1. **WebSocket 服务端**：监听并响应 `HTTP/1.1 101 Switching Protocols`（`Sec-WebSocket-Protocol: plugin.v3.internetdownloadmanager.com`）。
  2. **命名管道服务端**：`CreateNamedPipeW("\\\\.\\pipe\\IDMNetworkMonitor.%u")`，按会话 ID 隔离。
- **进程分类策略**：内置三组进程过滤表——代理/安全软件列表（`avp|AdguardSvc|privoxy|Proxifier...`）、忽略进程列表（`idman|services|svchost|lsass|ida|windbg...`）以及 50+ 浏览器白名单（`chrome|msedge|firefox|brave|vivaldi...`）。
- **流媒体与响应接管**：内置 `inflate 1.3`（zlib）解压响应体，支持解析 DASH MPD（`:dash:schema:mpd:`）、HLS、F4M（`<bootstrapInfo>`）、CloudFront 签名参数（`Policy|Signature|Key-Pair-Id`）与受保护内容检测（`"protected content"`）；接管下载时返回 `HTTP/1.0 204 IDM\r\n` + `X-IDM-Status: %llu\r\n`。
- **原生悬浮按钮渲染**：内置 `IDM_Download_Panel_controller2_class` 与 `IIDMButtonManager` / `IIDMButtonManager2`（`CreateIDMButton3`、`CreateDownlSelWtIDMButton`），由桌面端直接绘制“下载该视频”悬浮条。
- **内部虚拟协议方案**：`dhstoidm:` / `dhs2toidm:`、`hlstoidm:` / `hls2toidm:`、`ytatoidm:` / `yta2toidm:` / `yta3toidm:`、`mpdatoidm:`、`idmreg:`，以及扩展侧上下文 `idmrs://youtube/video/`、`idmrs://facebook/video/`、`idmrs://instagram/video/`。

---

## 3. 浏览器扩展与 `MSG#` 私有通信协议

### 3.1 `IDMGCExt.crx`（MV3 `6.42.42`）三层协同

1. **`document.js`（主世界 Hook）**：Hook `XMLHttpRequest.prototype` 与 `window.fetch`，向匹配请求追加自定义 `Accept` 头（`application/vnd.t1c.pxr-<reqid>` / `application/vnd.t1c.pfm-<reqid>`），实现页面 JS 请求与 `webRequest` 网络事件的精确关联，并通过 `window.postMessage([1229212979, ...])` 回传响应体。
2. **`content.js`（页面探测与站点规则）**：
   - 显式限制仅在 Windows 生效（`navigator.platform.startsWith("Win")`）。
   - 内置 **ROT13 混淆的站点提取正则**（如解析 YouTube `ytcfg.set({... "EXPERIMENT_FLAGS": ... "STS": ... "PLAYER_JS_URL": ...})` 以及播放器 JS 中的签名解密函数结构）。
   - 测量 `<video>` / `<iframe>` 屏幕位置与尺寸，上报给 `background.js`。
3. **`background.js`（Service Worker）**：通过 `WebSocket`（`ws://127.0.0.1:1001/`）或 `Native Messaging`（`com.tonec.idm`）与本地通信；在 `IDMMsgHost.exe`（`FUN_00402830`）中，Native Messaging 的 `[4B len][JSON string]` 会被剥离首尾双引号并反转义后透传至命名管道。

### 3.2 `MSG#` 线协议格式与完整指令码表

编码格式（来自 `background.js` 的 `eb(...)` 与 `IDMNetMon64.dll` 的 `"MSG#%u#%u#%u#%u"`）：

```text
MSG#<seq>#<type>#<v>#<flags>[:<int_arg1>:<int_arg2>...][,<key>=<len>:<str> | ,<key>=<num> | ,<key>=<len>%<b64> | ,<key>=<len>/<raw>...];
```

| `type`    | 方向      | 含义与关键字段                                                                                                                                |
| :-------- | :-------- | :-------------------------------------------------------------------------------------------------------------------------------------------- |
| `0`       | 双向      | 心跳 / Keepalive（15s 定时器）                                                                                                                |
| `1`       | 双向      | 通用 ACK/响应（`d[0]` 为原请求 `seq`）                                                                                                        |
| `2`       | Ext → IDM | 扩展握手 Hello（版本、浏览器类型、`manifest_version`、代理配置 `[125]`）                                                                      |
| `3`       | IDM → Ext | 服务端 Hello（协议版本 `d[0]`、DPI/缩放比例 `d[4]`/`d[8]`）                                                                                   |
| `4`       | IDM → Ext | 全局拦截开关位图（`flags`）与正则过滤规则同步（`a[1..4, 9..11, 18..21]`）                                                                     |
| `5` / `6` | 双向      | 浏览器窗口创建/关闭（`windowId`）与标签页状态同步                                                                                             |
| `8`       | 双向      | 悬浮下载面板生命周期控制（隐藏/显示/销毁）                                                                                                    |
| `10`      | Ext → IDM | **请求显示原生悬浮下载按钮**：传入 `[0xFFFFFFFF, winHandle, x, y, 0, mediaCount]`（屏幕坐标已乘 DPI 缩放）                                    |
| `11`      | IDM → Ext | 重置/关闭当前悬浮面板                                                                                                                         |
| `12`      | IDM → Ext | **跨进程请求关联**：IDM 网络监控拦截到连接后，反查扩展对应的 Tab/Frame、排除规则、Cookies（`flags & 32`）或触发视频栏                         |
| `13`      | IDM → Ext | 下载拦截决策（通知扩展放行、取消或通过 `[19, ...]` 提取请求体）                                                                               |
| `14`      | Ext → IDM | **下发单个下载任务**：URL `[6]`、Referer `[50]`、PageURL `[7]`、Flags `[8]`、Cookies `[51]`、UA `[54]`、POST 数据 `[100]/[102]`、代理 `[121]` |
| `15`      | Ext → IDM | 批量下载头（总数量 + 公共 UA/Cookies/Referer），后接多条 `type=14`                                                                            |
| `16`      | Ext → IDM | HTTP 请求/响应元数据与流片段转发（URL `[110]`、内容 `[115]`）                                                                                 |
| `18`      | IDM → Ext | 下发站点专用媒体提取规则（正则表 `102`, `111..149`）                                                                                          |
| `19`      | Ext → IDM | 上报 XHR/Fetch 拦截到的完整请求头与请求体                                                                                                     |
| `20`      | IDM → Ext | 查询浏览器当前代理配置（返回 `[121]`、`[122]`）                                                                                               |
| `21`      | Ext → IDM | 上报新观测到的 HTTP 请求上下文                                                                                                                |
| `22`      | IDM → Ext | 调用 `browser.notifications.create` 弹出浏览器通知                                                                                            |
| `23`      | Ext → IDM | `browser.downloads.onCreated` 接管事件上报（`[132]`、`[133]`、`[134]`）                                                                       |
| `24`      | IDM → Ext | 查询指定 URL 的 Cookies（返回 `[51]`）                                                                                                        |
| `100`     | 双向      | 回显测试                                                                                                                                      |

---

## 4. `IDMan.exe` 内部对象模型与核心模块（473 个 C++ RTTI 类实证）

通过提取 `IDMan.exe`（PDB 路径 `s:\IDM_projects\IDM_vs2008_2\Release\IDMan.pdb`）中的 **473 个 C++ RTTI 类名**，完整还原出主程序的内部模块划分：

1. **多协议传输引擎（完全自研，非 libcurl）**：
   - 统一基类 `Session` / `Connection`，派生出：`HTTPSession`/`HTTPConnection`、`FTPSession`/`FTPConnection`、`MMSSession`/`MMSConnection`（微软流媒体协议）、`RTMPSession`/`RTMPConnection`/`RTMPPacket`/`AMFObject`/`AMF3ClassDefinition`（Adobe RTMP/AMF3）、`ProxyConnection`/`CSocks`。
   - 配套组件：`CInetConnector`、`CRedirectsHistory`、`CWebAuthorization`、`CCookieMonster`、`CCookieArray`。
2. **分段调度、限速与队列**：
   - `CDownloadSession` / `CSessionsArray`：管理单任务多连接分片。
   - `CMaxConnNumbers` / `IDM_STRUCT_SITE_MCN`：按站点配置最大并发连接数。
   - `CSpeedLimiter` / `CLimitMonitor`：全局/单任务限速与配额控制。
   - `CDownloadQueue` / `CQueuesArray` / `CSchedulerInfo`：定时队列与自动关机（`CShutDown`）。
3. **内置媒体解析与容器处理（不依赖 FFmpeg）**：
   - `CM3UParser`（`MasterPlaylist`、`MediaPlaylist`、`MediaSegment`、`MPLVariant`、`decodingState`）
   - `CMp4DashReader` / `CSidxParser`（DASH `sidx` 分片索引解析）/ `CMp4Converter`
   - `CTSReader` / `CTSAVMixer` / `CTSOutBeffer` / `CPMTStream` / `CPMTNetworksPIDs`
   - `CZipFormat` / `CZipPreviewDlg`（ZIP 远程预览）、`CAviFormat`、`CMp3Format`、`CMpgFormat`、`CWavFormat`
   - 配合外部 `idmvconv.dll`（13 个导出函数：`ConvertFlvToMp4`、`ConvertTsToMp4`、`MuxTSandTStoMP4`、`MuxMP4AndMKVToMKV`、`MuxMKVAndMKVToMKV`、`NormalizeWebmAudioStream_withProgress` 等）及 `IDMVMPrs64.dll`（`Parse1`、`GetMPDParserInfo` + `libxml2`）。
4. **站点爬虫（Site Grabber）**：
   - `CIDMSpiderDlg` / `CSpiderSettings` / `IDM_SPIDERFILTER` / `CLinksInJavaParser`（从 JS 中提取链接）/ `CParsersReleaseController`。
5. **自研持久化与文件类型库**：
   - `CDBMainArray` / `CDBIndexArray` / `CDBFileTypeIndexArray`（自研二进制索引存储，未使用 SQLite）。
   - `CContentTypeChecker` / `CContentTypesDatabase`（读取魔数为 `IDMFTYPE` 的 [IDMFType.dat](<file:///C:/Program%20Files%20(x86)/Internet%20Download%20Manager/IDMFType.dat>)）与 [defexclist.txt](<file:///C:/Program%20Files%20(x86)/Internet%20Download%20Manager/defexclist.txt>)（89 条默认排除规则）。
6. **主程序安全与签名差异**：
   - `IDMan.exe.BAK`（`6,047,568` 字节）与 `IDMan.exe`（`6,036,992` 字节）`imphash` 完全一致（`ccbcd3b80e9c1172fbf90eb66a5d86f0`），后者恰好缺失前者尾部的 `10,576` 字节 `Tonec Inc.` DigiCert Authenticode 签名；开启 ASLR/DEP/SafeSEH（2,249 项），未开启 CFG。

---

## 5. 跨平台（Windows + macOS）重建架构的修正建议

基于上述新发现，**原版 IDM 的核心竞争力并不只在于“多线程 HTTP 下载”，而在于以下 3 点**，重建时应据此调整架构：

| 维度                     | 原版 IDM 实证做法                                                  | 跨平台重建的修正建议                                                                                                                                          |
| :----------------------- | :----------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **浏览器悬浮按钮**       | `MSG#10` 传屏幕坐标给原生程序绘制                                  | 跨平台（尤其 macOS 多屏/Spaces/权限限制）**应改为在 `content.js` 用 Shadow DOM + CSS 注入悬浮条**，比原生窗口叠加稳定得多                                     |
| **WFP 重定向与全局接管** | `idmwfp64.sys` 重定向 + `IDMNetMon64.dll` 204 接管                 | **放弃内核驱动**，改用「MV3 扩展（`webRequest` + `document.js` Hook）+ 本地 WebSocket/Native Messaging 服务端」为主；桌面端非浏览器捕获仅作可选本地 HTTP 代理 |
| **站点专用规则与流媒体** | `IDMNetMon64.dll` + `content.js` ROT13 正则 + 自研 TS/MP4/MKV 混流 | **保留扩展侧 `document.js` XHR/Fetch 关联标记思路**，将站点规则做成**可热更新的插件/规则脚本**；底层混流直接调用 **FFmpeg**，协议层弃用已过时的 MMS/RTMP/TDI  |
| **推荐整体栈**           | Win32 MFC + 自研二进制 DB                                          | **Rust Core Daemon（`tokio` + `hyper` + SQLite + FFmpeg）+ Tauri 2 UI + MV3 扩展**，通过本地 WebSocket（首选）+ Native Messaging（兜底）双通道通信            |
