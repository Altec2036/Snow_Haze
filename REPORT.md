# silentIO — SPTM 绕过技术报告

> 代号 **silentIO** · *a write SPTM never sees*
> （SmartIO 为苹果协处理器本名，代码标识符沿用硬件名）

> 目标设备：iPhone 16 Pro（iPhone17,1 / A18 Pro / t8140）· iOS 18.6.2（22G100 / xnu-11417.140.69）
> 状态：**机制完整、静态验证充分、运行时未验证**（截至 2026-09-13 无实机数据）
> 站位约束：**仅验证绕过是否成立，绝不进入正式越狱**（无 bootstrap / 无 hook / 无持久化）

---

## 1. 这是什么

利用 **SmartIO 协处理器（RTKit 固件）作为"不受 SPTM 管束的写者"**，把一笔 8 字节数据写进被 SPTM 保护的 XNU 页表页，从而取得任意物理读写能力。

**定性**：不是内存安全漏洞，是**缓解机制绕过（mitigation bypass）**。整条链没有内存破坏、没有逻辑 bug、固件不崩溃。真正的漏洞是前置的 kernel RW（DarkSword，第三方）。本机制回答的是"拿到 kernel RW 后，怎么跨过 SPTM 那道墙"。

**前置条件**（与 Titan 完全一致）：
- `kalloc`：永久内核内存分配
- `kmap`：把任意物理页映射进用户空间（在 PPL/SPTM 允许范围内）

---

## 2. 机制：七步链

| # | 步骤 | 依赖 |
|---|---|---|
| 1 | DarkSword 取得 kernel RW | 第三方漏洞 |
| 2 | 注册 IOSurface 原语（`kalloc` / `kmap`） | 仅需 entitlements |
| 3 | 定位 SmartIO carveout：读 `/chosen/memory-map` 的 16 个 `MemoryMapReserved-*`，用版本串 `RTKit-2784.140.9` 校验 | DeviceTree（iBoot 运行时填充） |
| 4 | `kmap` carveout → 在固件页表池（VM `0x22000`，16KB 粒度）里为目标物理页加一条 L3 映射 | 直接写固件页表池 |
| 5 | 扫描水印 `0x7777777777007777` 定位睡眠线程的 saved frame，改写字段：ELR=`memcpy(0x77e8)`、x0/x1/x2=dst/src/8、x30=`dead_loop(0x8840)`、SPSR=`0x3C4`、CPACR=`0x300000` | 帧布局（Unicorn 验证） |
| 6 | 线程被唤醒 → 调度器恢复段（0x849c–0x8560）装载帧 → `eret` → 执行 memcpy → `ret` 到 dead_loop | 调度器（待实测） |
| 7 | AP 侧读回校验；必要时补一帧 `dcache_op_poc(0)`（0x8858）清缓存 | 缓存一致性 |

**Stage C 证明**：同一条路径把标记值 `0x4141414141414141` 写进**本进程 pmap 的 L1 空闲槽** → AP 读回确认 → `exit(0)` → 内核 `pmap_deallocate_all_leaf_tts` 撞上 block mapping → **panic → 系统生成 .ips**（金标准证据）。

---

## 3. 固件侧已验证事实（SmartIO RTKit）

**镜像映射**：`file offset = VM + 0x401d`（im4p 头 0x1d + Mach-O 基址 0x4000，三段统一）。旧工具按 `+0x1d` 反汇编会全错。

**两套帧布局**（Unicorn 哨兵模拟 + 反汇编双证）：

| 字段 | 调度器切换帧（0x348，唤醒路径） | 异常帧（0x350，装载器路径） |
|---|---|---|
| x0–x28 | 0x00–0xE0 | 同 |
| x29（水印槽） | 0xE8 | 0xE8 |
| **x30** | **0xF0** | **0xF0** |
| SP (sp_el0) | 0xF8 | — |
| ELR | 0x100 | 0x100 |
| SPSR | 0x108（0x3C4） | 0x108 |
| CPACR | 0x110（0x300000） | 0x110 |
| FPSR / FPCR | 0x118 / 0x120 | 同 |
| FAR / PAR / ESR | — | 0x328 / 0x330 / 0x338 |

> ⚠️ 历史 bug：`FRAME_X30` 曾误记为 0xF8——在切换帧里 0xF8 是**栈顶槽**。写错会导致 memcpy 一 `ret` 就飞。已修正为 0xF0。

**恢复路径**：
- 调度器：0x849c … `add sp, sp, #0x348` → 0x8560 `eret`
- 装载器：0x8630 … `add sp, sp, #0x350` → 0x86dc `eret`
- 两段尾部都是**裸 `eret`**（无 `eretab`/`eretaa`）；帧构造函数（0x9c98–0x9ccc）只写裸字段，**无签名字段、无 PACGA**。

**关键原语**：`memcpy` 0x77e8（x0/x1/x2 = dst/src/len）、`dead_loop` 0x8840（`isb; dsb sy; wfi; b`）、`dcache_op_poc` 0x8858（`x0<2` = `dc csw` 清缓存；`=2` 失效；`>2` 清+失效）。

**页表/内存属性**：池基址 `0x22000`（`adrp x19, #0x22000` 确认）；16KB 粒度（`mov w8, #0x40000000` = `TG1_GRANULE_16KB`，XNU 权威定义）；MAIR = `0x0004ff004ff400ff` → **attr0 = 0xFF = Normal Write-Back**（我们 PTE `0x403` 的 AttrIdx=0，普通回写内存，memcpy 不会踩 device-memory 对齐坑）。

**线程/调度**：存在 `_rtk_power` / `power` 线程（Titan 在 AGX 上劫持的同款目标）、`_RTK_semaphore_signal/wait`、`__rtk_thread_list`、`__rtk_scheduler_init`、ARMv8 定时器。

---

## 4. 内核侧已验证事实（XNU 18.6）

- **panic 触发条件**（`pmap_deallocate_all_leaf_tts`）：扫描 `first_ttep[0 .. ttn_index(~0)]`（**整张 L1**）；命中条件 `*ttep & ARM_TTE_VALID` 且 `(tte & ARM_TTE_TYPE_MASK) == ARM_TTE_TYPE_BLOCK`
- `ARM_TTE_VALID = 0x1`、`TYPE_MASK = 0x2`、`TYPE_BLOCK = 0x0`（`osfmk/arm64/proc_reg.h`）→ 我们的 `0x4141414141414141`（bit0=1、bit1=0）**必然命中 block 分支**
- panic 格式与社区参照图逐字段一致：
  `pmap_deallocate_all_leaf_tts: found block mapping, ttep=%p, tte=%p, pmap=%p, first_ttep=%p, level=%u`
- 调用者 `pmap_destroy_internal`（进程退出）→ `exit(0)` 路径成立；`pmap_trim_self` 只裁 nested pmap，不影响我们
- `pmap_enter` → `sptm_map_page` 由 SPTM 裁决；XNU 侧**无 PA 白名单**（`pa_valid` 只区分"内核托管 vs I/O"，非托管走 MMIO 同款路径）
- XPF 对 18.6.2 真内核 0.23s 解析出全部关键偏移（`cpu_ttep` / `allproc` / `vm_map.pmap` / IOSurface 结构等）

---

## 5. SPTM 侧已验证事实

- SPTM 为 IPSW 独立文件 `Firmware/sptm.t8140.release.im4p`（171KB，**无 KBAG 未加密**；`bvx2` 头但用 LZFSE 原样可解 → 983KB Mach-O）
- SPTM 读 `chosen/memory-map` 与 `chosen/carveout-memory-map`
- **UAT 子系统**管理协处理器共享 carveout（`/arm-io/sgx` 的 `gpu-iouat`、`gfx-shared-region-*`）；retype 断言显示 **共享 carveout 帧类型为 `XNU_IOMMU`（归 XNU 所有）**，仅在 `XNU_IOMMU ↔ XNU_DEFAULT` 间转换 → 协处理器 carveout 不是 SPTM 独占保护帧（利好 kmap）
- **IO filter** 机制（`sptm_init_parse_io_space` / `sptm_compute_io_filters` / `sptm_io_filter_protected_paddr`）：SPTM 可按 PA 范围过滤设备写。设备树里有 `pmap-io-filters`（5 条 ×8 字节，`PCMA` tag），属 UAT/GPU 那一路
- 违规分类 194 条，关键：`VIOLATION_FRAME_OWNER` / `FRAME_PROTECTED` / `ILLEGAL_MAP` / `ILLEGAL_PTE_WRITABLE` → **裁决失败返回违规码，不是立即 panic**

---

## 6. 假设链状态（8 环）

| # | 假设 | 状态 | 证据 |
|---|---|---|---|
| ① | XPF/DarkSword 在 18.6.2+A18 可用 | ✅ XPF 已证实 / ⚠️ DarkSword 待实测 | 主机 XPF 跑真 kernelcache 成功 |
| ② | carveout 可定位 | ✅ 编码已定 / ⚠️ 运行时槽位待实测 | DeviceTree + XNU 源码双向确认 |
| ③ | kernel 可 kmap carveout | 🟡 XNU 侧无阻 / ⚠️ SPTM 裁决待实测 | `pa_valid` 分析 + carveout 帧为 XNU 所有 |
| ④ | 固件页表布局如审计 | ✅ | 池基址/粒度/MAIR 静态确认 |
| ⑤ | 帧布局与 ERET 劫持 | ✅ | Unicorn 端到端（恢复段→memcpy→写入→dead_loop） |
| ⑥ | 目标线程会被调度 | 🟡 机制有据 / ⚠️ 待实测 | power 线程 + 信号量 + 调度器 + 定时器存在 |
| ⑦ | 协处理器写不受 SPTM 约束 | ❓ **纯待实测** | 已定位机制名（IO filter），无法离线定论 |
| ⑧ | 写后 kernel 可读回 | 🟡 高置信 / 待实测 | physmap 读路径；缓存已加兜底 |

**只有 ⑥⑦ 需要实机**，其余都有离线证据。

---

## 7. 先例关系（Titan / momentarius）

| | Titan（AGX） | 我们（SmartIO） |
|---|---|---|
| 协处理器 | AGX (GPU) | SmartIO |
| 固件家族 | RTKit | RTKit（同一 gadget） |
| 就绪判定 | 轮询水印 `0x7777777777777700` | 扫描水印 `0x7777777777007777` |
| 帧 CPACR | `0x300000` | `0x300000`（一致） |
| 写后 | `ROP_CALL(clear_cache)` | `dcache_op_poc(0)` 兜底 |
| 目标线程 | power thread | power thread（同款） |
| 让 XNU 页表可见 | **microPPL 绕过**（改 hibernate context 的 TTBR1 换页表） | **直接写固件页表池**（kmap 一次可达，无 hibernate 时序依赖） |
| 终局 | 自引用 PTE → PPL/SPTM RW | 同（MAGIC_PT 窗口） |

**关键结论**：Titan 的 microPPL 绕过对应我们的 `fw_add_mapping`——**我们没有漏步骤**，只是能用更简单的方式达成（因为可以直接 kmap carveout 改页表池）。
**备选方案**：若直接写页表池失败，我们固件同样具备 hibernate 机制（`__arm_arch_hibernate` 0x8a30 / `__arm_arch_resume` 0x8ba0 / `__arm_hb_context_addr` 0x43568 / TTBR1@+0x108），可切换为 Titan 式 TTBR 换页表路线。

**Titan 的修补历史**（即本机制族的到期方式）：
- iOS 17.4 beta 4：microPPL 绕过被修（不再恢复 TTBR0，TTBR1 改硬编码）
- iOS 18.1 beta 4：ROP gadget 被修（给 AGX 加 instruction PAC，用 **PACGA 校验线程状态签名**：PC / LR / CPSR / X16 / X17）
- iOS 26：IPC port stealing 被修（`ipc_port->ip_nsrequest` 加 data PAC）

---

## 8. 支持范围与寿命

| 固件版本 | RTKit 版本 | 指令数 | PAC/AUT（含 pacga） | eret |
|---|---|---|---|---|
| **18.6.2**（目标） | RTKit-2784.140.9 | 27,843 | **0** | 4 × 裸 eret |
| 26.0 | — | 27,834 | **0** | 4 × 裸 eret |
| 26.6.1 | RTKit-3255.160.4 | 27,853 | **0** | 4 × 裸 eret |
| **26.6.2**（当前最新·签名中） | RTKit-3255.160.4 | 27,853 | **0** | 4 × 裸 eret |

> **阳性对照**：同一扫描器扫 18.6.2 XNU 内核（352,906 条指令）→ `ldrab ×183`、`ldraa ×50`。扫描器有效，"零"是真零。

**寿命到期条件（准确形态）**：不是某个版本号，而是**苹果何时把给 AGX 的那套 PACGA 线程状态签名搬到 SmartIO**。搬过来当天机制死亡。因此每个新版本固件审计的第一项 = 跑一遍 PAC 扫描。

**实际可用上限**仍受前置 kernel RW 限制（DarkSword：15.0–18.7.1 + 26.0–26.0.1）；机制本身活到至少 26.6.2。

---

## 9. 上机操作手册

1. 签名安装 `Dopamine-unsigned.ipa`（entitlements：`Application/Dopamine/Dopamine.entitlements`）
2. 设置里打开 **Verbose Logs**（app 用 pipe 接管 stdout，插件日志直接显示在 app 内日志视图，无需 Console.app）
3. 点 Jailbreak，关注前缀：
   - `[P1-1]`~`[P1-6]`：carveout 定位与固件探测（**全量发回**）
   - `[SC-1]/[SC-2]/[SC-3]`：Stage C 写入/读回/倒计时
4. 预期流程：XPF 找偏移 → `Exploiting Kernel (DarkSword)` → `Bypassing SPTM (SmartIO)` → 探测日志
5. 当前包为 **Stage 1（只读探测）**：跑完刻意返回失败，**不做任何固件写入**，重启即恢复原生状态

**Stage C 的 .ips 获取**：panic 后到 设置 → 隐私与安全性 → 分析与改进 → 分析数据，取最新 `panic-*.ips`，截图 panicString（`tte=0x4141414141414141 … level=1 @pmap.c`）。

**失败判读**：
- `[P1-1]` 候选 0 个 → carveout 节点/编码与预期不符
- kmap 失败 → 假设③（SPTM 拒绝映射），错误返回、无崩溃
- 写后读回不一致但补清缓存后一致 → 缓存一致性缺口（已有日志标记）
- 始终不一致 → 假设⑥/⑦（线程未唤醒 或 IO filter 拦截）

---

## 10. 站位约束与证明标准

**永不执行**：bootstrap 解压、launchd hook、tweak 注入、任何重启后仍生效的持久化。

**阶段闸门**（`smartio_stage.h`，构建期 `-D SMARTIO_MAX_STAGE=N`）：
- `1` = 只读探测（**零写入**，当前包）
- `2` = 固件写机制证明（目标 carveout scratch）
- `3` = **.ips 金标准**（写 L1 槽 → 读回 → exit → panic）
- `4` = 窗口能力展示（默认不做）
- 每一级推进需：上一阶段日志人工复核 + 用户明确同意

**双重结构性保险**：`exploit_init` 不含任何 bootstrap 调用；SmartIO 返回失败时 Dopamine 的 `doExploitation` 在 bootstrap 前整体中止。

**为什么用 .ips 而非自写日志**：自写日志 = 运动员当裁判。`.ips` 由系统 panic 处理器生成，带内核源码行号与 incident ID，我们改不了一个字。

---

## 11. 已知风险与未决项

1. **假设⑦（IO filter）是最大的未知**——SmartIO 固件核的 store 是否被当作"设备写"过滤。若被拦，Stage C 写不进去、无 panic；这是干净失败，无副作用。
2. 仍只有文件级证据：无 PAC ≠ 存在其他运行时校验。
3. 26.7 / 27 未扫（iPhone17,1 目前无对应公开 IPSW）。
4. Stage A 仍会运行 DarkSword 内核漏洞利用（进程内、瞬时、重启即失），这是取得 kernel RW 的必要代价。
5. **建议改进（未实施）**：布帧时同时武装多个水印帧（memcpy 写同一值是幂等的），可显著提高"线程被调度"的命中率；代价是每个执行过的帧会烧掉一个线程（建议上限 2–4 个），需权衡协处理器稳定性。

---

## 附录：工具清单

| 工具 | 用途 |
|---|---|
| `fw_dis.py` | 固件反汇编（正确 VM↔file 映射） |
| `fw_frame_verify.py` | Unicorn 哨兵验证帧槽位映射 |
| `fw_write_primitive_sim.py` | Unicorn 端到端写原语闭环 |
| `smartio_structure_check.py` | 跨版本结构/PAC 审计 |
| `fetch_entry.py` | HTTP Range 从 IPSW 抽单文件 |
| `kc_decompress.py` | kernelcache 解压 + MH_FILESET 成员解析 |
| `build_smartio_exploit.sh` | 插件编译打包（阶段闸门） |
