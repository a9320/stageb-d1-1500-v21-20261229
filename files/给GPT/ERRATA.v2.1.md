# ERRATA.v2.1 · D1-1500 评估器 v2.1 修订与重评说明 · 2026-12-29

> 依据：GPT建议66（v2 审查：v1 保留 PASS / 条件 7 PASS / 条件 5 本次实际日志有充分支持 / 条件 1–4 独立复算不足 / 条件 8 未硬约束 23 / 测试覆盖不足 / MANIFEST.v2 与 delivery_record.v2 PASS；要求 evaluator v2.1 最小修订四项后对同一 1500 原始证据重评）。
> 性质：**评估器修订 + 历史证据重评（v2.1）**；原始 v1 证据与 ZIP 未修改；未重跑 D1、未创建 dummy、未注册/启动 SYSTEM 任务、未改规则、未进 1b。

## 一、v2.1 四项修订（对应 GPT66 §五）

1. **条件 8 严格清单**：恰好 23 个唯一预期路径；清单表格每一行必须可解析；拒绝重复路径/缺失路径/无法解析行；逐文件 sha256+字节数匹配；companion == sha256(MANIFEST.sha256)；**外部固定基准**：sha256(MANIFEST.sha256) == `c32cdee4d36d336a14879779c2319bfbe48ac93985b5416501da9abb513f4ad9`（KNOWN_V1_MANIFEST_SHA）、sha256(final/final_result.json) == `f65ac8924b561c25dce9337f52bfc09c084c315c5ed9f354ee849da53e97a11e`（KNOWN_V1_FINAL_SHA）。
2. **条件 1–4 独立复算（不再只信 ok=true / 汇总布尔）**：
   - 条件 1：重算 guard `pre_delete_precheck.detail.actual` 9 字段（name/display_name/instance_id/direction/action/enabled/profile/program/program_sha256）== expected_object.json；`load_expected_object` 9 字段 == expected；anchor sha；SYSTEM 身份；run_id/task_name 一致性。
   - 条件 2：delete `detail.command` == `Remove-NetFirewallRule -Name <expected GUID> -PolicyStore PersistentStore` 模板；`detail.name` == expected.name；guard sha 一致性（phase1 copy_guard_script == task_verified）；group_zero 探针。
   - 条件 3：从 `post/post_snapshot.json` 重建对象集合（total==677；same Name/DisplayName/InstanceID == 0）；group_count==0 来自 postcheck 探针（canonical 快照 schema 7 字段无 Group，已注明）。
   - 条件 4：用 `phasea_lib.canonicalize` 从 `pre/baseline_snapshot.json` 与 `post/post_snapshot.json` 重新计算 canonical hash → 与 baseline 常量（base/filter/full）一致且 post==baseline；profiles：`pre/profiles.json` vs `guard_result.post_delete_checks.detail.profiles_after`（guard 采集的原始 post profiles）语义比较。
3. **条件 5 加强**：事件唯一性（guard_start / guard_result_written / self_unregister=SUCCESS / guard_end 各恰好 1 次）；时间序交叉核验（task start ≤ guard started ≤ log start ≤ result_written ≤ self_unregister ≤ guard_end ≤ postcheck；guard ended ≥ result_written）；PID 匹配；run_id/task_name 一致；task_gone；benchpilot_zero。
4. **测试补足**：`evaluator_v2_1_tests/test_evaluator_v2_1.py` 20 用例（真实证据 PASS+sidecar；条件 1 expected/actual 字段不一致；条件 2 name/命令错误；条件 3 snapshot 重建冲突；条件 4 snapshot/profiles 篡改；条件 5 同 PID 跨 run 时间线/重复事件/缺 guard_end/不可解析时间戳；条件 8 清单缩为 1 行/重复路径/缺路径/无法解析行/非已知基准/v1 FAIL 被改；v1 保留必须存在）。

## 二、v2.1 重评结果（对原始 1500 证据；只读）

| 条件 | 结果 |
|---|---|
| 1_target_identity_check | True |
| 2_deletion_action | True |
| 3_post_object_set | True |
| 4_integrity_check | True |
| 5_task_cleanup | True |
| 6_final_result_write | True |
| 7_readback_hash | True |
| 8_evidence_complete | True |
| **run_acceptance（v2.1）** | **PASS** |

- v2.1 最终结果 sha256：`0ac3ba734fd982199079c1937cb03ddc99643c43f90a884b4f9f5405d6f0a431`（sidecar `final_result.v2.1.sha256` 同值）。
- 回归测试：20/20 OK（离线；临时副本变异，不改原始证据）。
- 原始 v1 保留：`final_result.v1.json` sha256 `f65ac8924b561c25dce9337f52bfc09c084c315c5ed9f354ee849da53e97a11e`（= 原始 v1 final_result.json）；原始 v1 ZIP（386,890 B sha256 `7b208c78…2ed67f`）未修改。
- **状态：v2.1 重评结果待 GPT 终审；D1 运行验收最终认定待终审通过后确认。**

---

*ZCode 主会话，2026-12-29；evaluator v2.1 + 重评包。*
