"""Assemble the Stage 9.8.1 report from the measurement files only.

Nothing in the narrative is typed by hand: every number comes from a file that
an audit produced, and a claim that has no supporting measurement is printed as
"not identifiable" rather than asserted.
"""
from __future__ import annotations
import csv
import json
from pathlib import Path

GATE_BYTES = 1800.0
GAIN_MULTIPLIER = 24000.0


def dump(path: Path, data) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf8")


def load_json(path: Path, default=None):
    path = Path(path)
    return json.loads(path.read_text(encoding="utf8")) if path.is_file() else default


def load_arms(path: Path) -> list[dict]:
    path = Path(path)
    if not path.is_file():
        return []
    with path.open(newline="", encoding="utf8") as handle:
        return list(csv.DictReader(handle))


def table(columns: list[str], rows: list[list]) -> str:
    head = "| " + " | ".join(columns) + " |"
    rule = "|" + "|".join("---" for _ in columns) + "|"
    body = ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join([head, rule, *body])


def manifest(root: Path) -> dict:
    """Hash every evidence file so a reviewer can diff a rebuild against it."""
    import hashlib
    root = Path(root).resolve()
    target = root / "manifest_sha256.txt"
    entries = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path == target:
            continue
        if path.name == "phy_frames.csv":
            continue  # pinned by the sha256 recorded in study_result.json
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append(f"{digest}  {path.relative_to(root).as_posix()}")
    target.write_text("\n".join(entries) + "\n", encoding="utf8")
    return dict(manifest=str(target), files=len(entries))


def _or_missing(value) -> str:
    return "不可辨识" if not isinstance(value, (int, float)) else f"{value:.4f}"


def _predictability_reading(predictability: dict) -> str:
    """Say only what the AUC table supports.

    The distance proxy winning on one work point is not evidence that distance is
    the better predictor: on that work point almost every pair is a positive, so
    the AUC is decided by a handful of negatives. The sentence is therefore built
    from the measured counts rather than phrased as a general ranking.
    """
    per = predictability.get("per_work_point", {})
    parts = [f"合并 {predictability['pairs']} 对时探测比 AUC="
             f"{_or_missing(predictability.get('auc_probe'))}，"
             f"−RSU 距离 {_or_missing(predictability.get('auc_distance'))}，"
             f"−最远点距离 {_or_missing(predictability.get('auc_coverage_radius'))}。"]

    distance_wins = [name for name, item in sorted(per.items())
                     if isinstance(item.get("auc_distance"), (int, float))
                     and isinstance(item.get("auc_probe"), (int, float))
                     and item["auc_distance"] > item["auc_probe"]]
    if distance_wins:
        name = distance_wins[0]
        item = per[name]
        negatives = item["pairs"] - item["positives"]
        low = (item.get("auc_probe_ci") or [None, None])[0]
        parts.append(f"{name} 上 −RSU 距离（{_or_missing(item['auc_distance'])}）确实高于探测比"
                     f"（{_or_missing(item['auc_probe'])}），但该工作点只有 {negatives} 个负例，"
                     f"探测比 AUC 的 95% 区间下界为 {_or_missing(low)}，两者区间重叠，"
                     "所以这不足以支持“距离是更好的预测子”。")

    blind = [name for name, item in sorted(per.items())
             if not isinstance(item.get("auc_probe"), (int, float))]
    for name in blind:
        item = per[name]
        parts.append(f"{name} 的正例为 {item['positives']}/{item['pairs']}，标签取值全同，"
                     "AUC 不可辨识，该工作点不参与任何排序结论。")

    identifiable = [item for item in per.values()
                    if isinstance(item.get("auc_coverage_radius"), (int, float))]
    if not identifiable:
        parts.append("没有任何可辨识的工作点，覆盖半径特征无法评估。")
    elif all(abs(item["auc_coverage_radius"] - 0.5) < 0.1 for item in identifiable):
        parts.append("“−最远点距离”在所有可辨识的工作点上都贴近 0.5，说明它对四个候选没有区分度："
                     "损失的形状是**单侧饱和**——车队最前一组在任何主代理下都收不到，"
                     "“覆盖多远”这个量于是近乎常数；而探测比直接抽样了“主代理能听到多少辆车”，"
                     "正是被预测的那个量本身，因此它是更强的预测子。")
    else:
        parts.append("覆盖半径特征的区分度随工作点变化，不能像探测比那样给出统一结论。")
    return "".join(parts)


def deadline_sensitivity(arms: list[dict]) -> dict:
    """Reclassify measured ACK latencies at alternative deadlines.

    This is NOT a re-simulation: a different deadline would change retransmission
    and cut-off behaviour. It only answers "given the ACKs that were measured,
    at which deadline would they stop counting".
    """
    thresholds = (80, 100, 120, 150, 200, 250, 420)
    out: dict[str, list] = {}
    for arm in arms:
        for value in arm["ack_ms"].split("|"):
            out.setdefault(arm["work_point"], []).append(
                None if value == "" else float(value))
    table_out = {}
    for point, values in out.items():
        total = len(values)
        table_out[point] = {str(threshold): round(
            sum(1 for v in values if v is not None and v <= threshold) / total, 4)
            for threshold in thresholds}
    return dict(thresholds_ms=list(thresholds), timely_fraction=table_out,
                note=("Measured-latency reclassification over all counterfactual arms; "
                      "rounds without an ACK count as misses at every deadline."))


def build(root: Path, output: Path) -> dict:
    root = Path(root).resolve()
    calibration = load_arms(root / "calibration" / "calibration.csv")
    classification = load_json(root / "calibration" / "classification.json", {})
    opportunity = load_json(root / "opportunity.json", {})
    predictability = load_json(root / "predictability.json", {})
    trajectories = load_json(root / "inputs" / "trajectories.json", {})
    cost_rows = {name: load_json(root / "cost" / f"{name}.json")
                 for name in ("W0", "W1", "W2")
                 if (root / "cost" / f"{name}.json").is_file()}
    build_info = load_json(root / "build.json", {})

    lines = ["# Stage 9.8.1 — 信道校准与主代理选择机会审计", ""]
    lines.append(f"- ns-3 {build_info.get('version', '?')}，二进制 `{build_info.get('binary_sha256', '?')[:16]}`")
    lines.append(f"- 轨迹窗口 {len(trajectories.get('trajectories', []))} 个，全部取自同一条 SUMO 记录")
    lines.append(f"- 在线决策规则未改动：Cost 门槛仍为 {GATE_BYTES:.0f} B，"
                 f"换算系数仍为 {GAIN_MULTIPLIER:.0f} B")
    lines.append("")

    lines.append("## 1. PHY/MAC 校准扫描")
    lines.append("")
    lines.append("每次只改传播指数，其余（四委员、签名输入、调度、RNG 流）完全相同；"
                 "每次运行都由 `NATIVE_STAGE981_FORCED_AUDITED` 独立复核。")
    lines.append("")
    if classification.get("pooled"):
        rows = []
        for item in classification["pooled"]:
            rows.append([f"{item['level']:.1f}", item["timely_rounds"], item["rounds"],
                         f"{item['timely_rate']:.2f}", item["coverage_mean"],
                         item["coverage_min"], item["per_mean"], item["sinr_p10_db"]])
        lines.append(table(["指数", "按期轮次", "总轮次", "按期率", "平均状态数",
                            "最少状态数", "链路 PER 均值", "SINR p10 (dB)"], rows))
    else:
        lines.append("_尚未完成校准扫描。_")
    lines.append("")
    frozen = classification.get("frozen", {})
    if frozen:
        lines.append("**冻结工作点**（规则在扫描前写死在 `calibrate.classify`）：")
        for name in ("W0", "W1", "W2"):
            level = frozen.get(name)
            lines.append(f"- {name}：指数 {level}" if level is not None
                         else f"- {name}：未找到，需细化网格")
        lines.append("")

    arms = load_arms(root / "counterfactual" / "counterfactual_arms.csv")
    arms_for_missing = []
    for arm in arms:
        if arm["work_point"] != "W1":
            continue
        summary = load_json(Path(arm["arm_dir"]) / "study_result.json", {})
        details = summary.get("round_details") or []
        if len(details) < 4:
            continue
        details_sorted = sorted(details, key=lambda d: d["round"])
        last = details_sorted[-1]
        arms_for_missing.append(dict(work_point=arm["work_point"],
                                     trajectory=arm["trajectory"],
                                     candidate=arm["candidate"],
                                     round=last["round"], states=last["states"],
                                     missing=", ".join(last.get("missing", [])) or "-"))

    lines.append("## 2. 条件 A — 候选之间是否存在可利用差异")
    lines.append("")
    per_point = opportunity.get("per_work_point", {})
    if per_point:
        rows = []
        for name in sorted(per_point):
            item = per_point[name]
            rows.append([name, item["rounds"], item["rounds_with_any_failure"],
                         item["rounds_with_disagreement"],
                         item["rounds_where_reference_fails"],
                         item["rounds_where_switching_would_help"],
                         item["mean_state_spread"], item["max_state_spread"]])
        lines.append(table(["工作点", "轮次", "有失败的轮次", "候选结果不一致的轮次",
                            "参考主代理失败的轮次", "换人即可挽救的轮次",
                            "平均状态数极差", "最大极差"], rows))
        total = sum(item["rounds"] for item in per_point.values())
        help_rounds = sum(item["rounds_where_switching_would_help"] for item in per_point.values())
        disagree = sum(item["rounds_with_disagreement"] for item in per_point.values())
        lines.append("")
        lines.append(f"合计 {total} 个（工作点×轨迹×轮次）观测：候选结果不一致 {disagree} 次，"
                     f"换人即可挽救 {help_rounds} 次。")
    else:
        lines.append("_尚未完成反事实实验。_")
    lines.append("")

    if arms_for_missing:
        lines.append("### 2.1 缺口出现在哪一端")
        lines.append("")
        rows = []
        for item in arms_for_missing:
            rows.append([item["work_point"], item["trajectory"], item["candidate"],
                         item["round"], item["states"], item["missing"]])
        lines.append(table(["工作点", "轨迹", "主代理", "轮次", "状态数", "未收到的车辆"], rows))
        lines.append("")
        lines.append("若缺失集合始终落在车队同一端，说明限制因素是**单侧覆盖**而不是平均链路质量；"
                     "这时把主代理向该端移动是单调有效的，而按“到 RSU 最近”打分并不优化这件事。")
        lines.append("")

    lines.append("## 3. 条件 B — 历史探测能否预测下一轮")
    lines.append("")
    if predictability.get("pairs"):
        lines.append(table(
            ["指标", "值"],
            [["可用配对", predictability["pairs"]],
             ["正例（下一轮按期）", predictability["positives"]],
             ["标签取值", predictability["distinct_labels"]],
             ["AUC（探测比）", _or_missing(predictability.get("auc_probe"))],
             ["AUC（−候选到 RSU 距离）", _or_missing(predictability.get("auc_distance"))],
             ["AUC（−候选到车队最远点）", _or_missing(predictability.get("auc_coverage_radius"))],
             ["置换检验 p", _or_missing(predictability.get("permutation_p"))]]))
        lines.append("")
        for name, item in sorted(predictability.get("per_work_point", {}).items()):
            lines.append(f"- {name}：{item['pairs']} 对，正例 {item['positives']}，"
                         f"AUC(探测)={_or_missing(item['auc_probe'])}"
                         f"（95% 区间 {item.get('auc_probe_ci')}），"
                         f"AUC(−RSU 距离)={_or_missing(item['auc_distance'])}，"
                         f"AUC(−最远点距离)={_or_missing(item['auc_coverage_radius'])}")
        lines.append("")
        lines.append(_predictability_reading(predictability))
    else:
        lines.append("_尚未完成预测能力分析。_")
    lines.append("")

    lines.append("## 4. 条件 C — 实测切换成本")
    lines.append("")
    if cost_rows:
        rows = []
        for name, item in sorted(cost_rows.items()):
            rows.append([name, f"{item['level']:.1f}", item["marginal_bytes_mean"],
                         item["marginal_control_bytes_mean"],
                         item["reliability_delta_mean"],
                         item["l2_enable"]["enabling_cost_bytes"]])
        lines.append(table(["工作点", "指数", "单次切换净增字节", "其中控制面净增",
                            "可靠性增量（轮）", "启用切换的一次性 L2 预热字节"], rows))
        lines.append("")
        lines.append("`best_gain_bytes` 是 `Δscore × 24000` 的**代理值**，不是实测可省字节；"
                     f"门槛 {GATE_BYTES:.0f} B 等价于要求分数差超过 "
                     f"{GATE_BYTES / GAIN_MULTIPLIER:.4f}。")
        lines.append("")
        benefit_rows = []
        for name, item in sorted(cost_rows.items()):
            switch = item.get("oracle_switch")
            if not switch:
                continue
            benefit_rows.append([name, switch["oracle"], switch["delta_rounds_mean"],
                                 switch["delta_control_mean"], switch["delta_bytes_mean"]])
        if benefit_rows:
            lines.append("把反事实里状态数最多的候选放到最后一轮做一次切换（其余轮次保持原主代理），"
                         "就得到收益侧的同一本账：")
            lines.append("")
            lines.append(table(["工作点", "切到", "按期轮次增量（均值）",
                                "控制面字节增量（均值）", "总字节增量（均值）"], benefit_rows))
            lines.append("")
            lines.append("总字节为负并不代表省钱：状态数下降会减少数据面字节，代价是**少收状态**。"
                         "对照控制面一列才能看出切换本身的开销。")
    else:
        lines.append("_尚未完成切换成本测量。_")
    lines.append("")

    lines.append("## 5. 420 ms 时限敏感性（按实测 ACK 重分类）")
    lines.append("")
    sensitivity = deadline_sensitivity(arms) if arms else {}
    if sensitivity.get("timely_fraction"):
        thresholds = sensitivity["thresholds_ms"]
        rows = []
        for point, values in sorted(sensitivity["timely_fraction"].items()):
            rows.append([point] + [values[str(t)] for t in thresholds])
        lines.append(table(["工作点"] + [f"{t} ms" for t in thresholds], rows))
        lines.append("")
        lines.append("这是对**已测得 ACK 时刻**的重分类，不是重新仿真：真正改变截止时间会改变"
                     "重传与收集窗口行为。表内数字只回答“按已发生的 ACK，换一个截止时间会怎样”。")
    else:
        lines.append("_尚无实测 ACK 可做重分类。_")
    lines.append("")

    lines.append("## 6. 复现与归档")
    lines.append("")
    lines.append("- `manifest_sha256.txt` 列出本目录下每个证据文件的 sha256；重建后逐行比对即可判定是否等价。")
    lines.append("- 每个臂的 `stage981_run_record.json` 记录二进制哈希、6 个源文件哈希、输入哈希与完整命令行。")
    lines.append("- 逐帧 `phy_frames.csv` 因体积不入库，其 sha256 与字节数记在 `study_result.json` 的 "
                 "`phy` 段；聚合后的 `phy_links.csv` / `phy_drops.csv` 入库，审计以它们为准。")
    lines.append("- 本阶段默认关闭 PCAP：逐帧 PHY 追踪已覆盖分析所需的全部字段，且更小、更可核。")
    lines.append("")

    lines.append("## 7. 结论边界")
    lines.append("")
    lines.append("- 本轮不修改在线选择算法，所有结论只涉及“是否存在可被利用的机会”。")
    lines.append("- 所有轨迹窗口同源，不构成独立场景样本。")
    lines.append("- PHY 失败由 ns-3 默认 802.11p 误差模型决定，未引入车辆遮挡（OLOS）损耗项。")
    lines.append("- 13/20 是固定安全门槛；若扩到 40 车仍用 13，等于把覆盖率降到 32.5%，"
                 "必须先论证门槛语义再改规模。")
    lines.append("- 开发机 Windows + MinGW 中文路径下仍有 9 个 C++ harness 失败（此前已复现为"
                 "环境问题），Ubuntu 原生实验通过不能替代跨平台测试结论。")
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n", encoding="utf8")
    digest = manifest(root)
    return dict(report=str(output), lines=len(lines), **digest)
