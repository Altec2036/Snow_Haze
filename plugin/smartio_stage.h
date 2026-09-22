/*
 * smartio_stage.h — 验证阶段闸门（站位约束的代码化；2026-09-12 用户两次收敛后的最终语义）
 *
 *   1 = Stage A：只读探测（memorymap dump + Phase-1 六项），零写入
 *   2 = + Stage B：固件写原语机制证明（carveout 无害 scratch；机制验证，非绕过证明）
 *   3 = + Stage C：★ .ips 金标准证明（2026-09-12 用户明确：只要这种 ips）
 *         （固件把 0x4141414141414141 写进本进程 pmap L1 空闲槽 → kernel 读回
 *          确认 → exit(0) → 内核 pmap 清理撞上 block mapping → panic →
 *          系统生成 .ips；证据由 OS 生成，非自写日志）
 *   4 = + Stage 4：窗口能力展示（MAGIC_PT 自引用 + 任意物理读 + 写闭环），
 *         在 panic 证明前执行并完整还原；仅用户明确要求时构建，默认不做。
 *
 * 永远到不了 5：正式 bootstrap（smartio_physrw_bootstrap / physrw_pte_init）
 * 不在 exploit_init 的任何路径上。推进阶段需要：
 *   ① 上一阶段真机日志人工复核通过 ② 用户明确点头 ③ 构建时 SMARTIO_MAX_STAGE=N。
 */
#ifndef SMARTIO_MAX_STAGE
#define SMARTIO_MAX_STAGE 1
#endif
