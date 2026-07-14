"""处置闭环：SOC 日志研判 → 情报分析 → 询问封禁 → 确认后执行。"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional

from app.block_service import format_block_reply, parse_environment
from app.soc_report_service import parse_query_scope, parse_time_window_hours
from app.threat_intel_service import extract_ips
from app.tools import firewall, soc, threatbook

_PENDING_MARKER = "【处置闭环·待封禁确认】"

_PLAYBOOK_HINTS = (
    "研判到封禁",
    "日志研判",
    "处置闭环",
    "研判-情报-封禁",
    "研判情报封禁",
    "研判→情报",
    "闭环处置",
    "攻击研判并封禁",
    "研判后封禁",
    "日志到封禁",
    "从日志到封禁",
    "情报分析并封禁",
    "恶意ip封禁闭环",
    "恶意IP确认",
    "恶意ip确认",
    "询问是否封禁",
    "一键处置",
    "全链路处置",
)

_AFFIRM_EXACT = {
    "是",
    "是的",
    "好",
    "好的",
    "可以",
    "行",
    "确认",
    "同意",
    "封",
    "封吧",
    "执行",
    "执行吧",
    "马上封",
    "立即封",
    "确认执行",
}

_AFFIRM_KEYWORDS = (
    "确认封禁",
    "执行封禁",
    "立即封禁",
    "马上封禁",
    "同意封禁",
    "进行封禁",
    "开始封禁",
    "对这些ip封禁",
    "对上述ip封禁",
    "全部封禁",
)

ProgressCb = Optional[Callable[[dict], None]]


def is_dispose_playbook_query(text: str) -> bool:
    t = text or ""
    lower = t.lower()
    if any(k in t for k in _PLAYBOOK_HINTS):
        return True
    # 「最近N小时攻击成功」+ 封禁/处置意图
    if any(k in t for k in ("封禁", "处置", "闭环")) and any(
        k in t for k in ("攻击成功", "攻击日志", "研判", "情报")
    ):
        return True
    if "研判" in t and "情报" in t and ("封禁" in t or "处置" in t):
        return True
    if "soc" in lower and "封禁" in t and any(k in t for k in ("研判", "情报", "恶意")):
        return True
    return False


def _normalize_reply(text: str) -> str:
    return re.sub(r"\s+", "", (text or "").strip())


def is_playbook_affirmative(text: str) -> bool:
    raw = (text or "").strip()
    if not raw:
        return False
    compact = _normalize_reply(raw)
    if compact in _AFFIRM_EXACT or raw in _AFFIRM_EXACT:
        return True
    if any(k in raw for k in _AFFIRM_KEYWORDS):
        return True
    # 「是，生产环境」「确认，灾备」等短肯定
    if re.match(r"^(是的?|好的?|可以|确认|同意)[，,。\s]*(生产|灾备|prod|dr|环境)?", raw, re.I):
        return True
    return False


def extract_pending_block_ips(messages: Optional[List[dict]]) -> List[str]:
    for msg in reversed(messages or []):
        if msg.get("role") != "assistant":
            continue
        content = msg.get("content") or ""
        if _PENDING_MARKER not in content:
            continue
        m = re.search(r"待封禁恶意IP[：:]\s*([^\n]+)", content)
        if m:
            return extract_ips(m.group(1))
        # 兜底：标记段落后的 IP
        idx = content.find(_PENDING_MARKER)
        return extract_ips(content[idx:])
    return []


def is_playbook_block_cancel(text: str, messages: Optional[List[dict]] = None) -> bool:
    if not extract_pending_block_ips(messages):
        return False
    return bool(re.match(r"^(否|不要|取消|算了)", (text or "").strip()))


def is_playbook_block_confirm(text: str, messages: Optional[List[dict]] = None) -> bool:
    """上一轮已给出待封禁列表，且用户肯定答复（可无 IP）。"""
    pending = extract_pending_block_ips(messages)
    if not pending:
        return False
    if is_playbook_affirmative(text):
        return True
    # 「确认封禁」但未带 IP：走闭环确认
    if any(k in (text or "") for k in ("确认封禁", "执行封禁")) and not extract_ips(text or ""):
        return True
    return False


def _attacker_ip(rec: dict) -> str:
    for key in ("攻击IP", "源IP", "源IP（sip）"):
        val = str(rec.get(key) or "").strip()
        if not val or val in ("无", "-", "null"):
            continue
        # 可能是逗号分隔
        ips = extract_ips(val)
        if ips:
            return ips[0]
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", val):
            return val
    return ""


def _has_attack_behavior(rec: dict) -> bool:
    """AI/规则研判：存在攻击行为（排除明确疑似误报）。"""
    verdict = str(rec.get("误报研判") or "待核实")
    if verdict == "疑似误报":
        return False
    if verdict == "实锤攻击":
        return True
    result = str(rec.get("攻击结果") or "")
    if any(k in result for k in ("成功", "失陷")):
        return True
    # 有攻击类型且非空
    atype = str(rec.get("攻击类型") or "").strip()
    return bool(atype and atype not in ("无", "-"))


def _emit(on_progress: ProgressCb, **event: Any) -> None:
    if on_progress:
        on_progress(event)


def execute_dispose_playbook(
    text: str,
    limit: int = 30,
    on_progress: ProgressCb = None,
) -> dict:
    scope = parse_query_scope(text, default_hours=1.0, default_limit=limit)
    hours = float(scope["hours"])
    limit = int(scope["limit"])
    steps: List[dict] = []
    window_desc = f"{int(hours * 60)} 分钟" if hours < 1 else f"{hours:g} 小时"

    _emit(
        on_progress,
        stage="playbook",
        status="running",
        message=f"① 日志拉取：时间窗 {window_desc}，最多 {limit} 条",
    )
    _emit(
        on_progress,
        stage="tool",
        status="running",
        tool="soc_api",
        message=f"正在拉取攻击成功日志（{window_desc} / 上限 {limit} 条）…",
    )
    soc_result = soc.soc_success_attacks(hours=hours, limit=limit)
    steps.append(
        {
            "tool": "soc_api",
            "arguments": {"action": "soc_success_attacks", "hours": hours, "limit": limit},
            "result_preview": json.dumps(soc_result, ensure_ascii=False)[:500],
            "result": soc_result,
        }
    )
    _emit(on_progress, stage="tool", status="done", tool="soc_api", message="① SOC 日志拉取完成")

    if soc_result.get("error"):
        return {
            "reply": f"【处置闭环】SOC 查询失败：{soc_result['error']}",
            "tool_steps": steps,
            "threat_intel": None,
            "block_result": None,
        }

    records = soc_result.get("records") or []
    _emit(
        on_progress,
        stage="playbook",
        status="running",
        message=f"② 日志研判：对 {len(records)} 条记录做攻击行为初判…",
    )
    attack_ips: List[str] = []
    attack_samples: Dict[str, dict] = {}
    for rec in records:
        if not _has_attack_behavior(rec):
            continue
        ip = _attacker_ip(rec)
        if not ip:
            continue
        if ip not in attack_samples:
            attack_ips.append(ip)
            attack_samples[ip] = rec

    _emit(
        on_progress,
        stage="playbook",
        status="done",
        message=f"② 研判完成：{len(attack_ips)} 个源 IP 存在攻击行为",
    )

    if not attack_ips:
        return {
            "reply": (
                f"【处置闭环】按提示词拉取：时间窗 {window_desc}、最多 {limit} 条，"
                f"实际命中 {len(records)} 条；研判后未发现需进入情报分析的攻击源 IP。"
            ),
            "tool_steps": steps,
            "threat_intel": None,
            "block_result": None,
        }

    _emit(
        on_progress,
        stage="playbook",
        status="running",
        message=f"③ 情报分析：核查 {len(attack_ips)} 个攻击源是否恶意…",
    )
    _emit(
        on_progress,
        stage="tool",
        status="running",
        tool="threatbook_api",
        message=f"正在查询威胁情报（{len(attack_ips)} 个 IP）…",
    )

    intel_rows: List[dict] = []
    malicious_ips: List[str] = []
    any_malicious_highlight = False

    for ip in attack_ips[:20]:
        tb = threatbook.query_ip_reputation(ip)
        steps.append(
            {
                "tool": "threatbook_api",
                "arguments": {"ip_address": ip},
                "result_preview": json.dumps(tb, ensure_ascii=False)[:400],
                "result": tb,
            }
        )
        sample = attack_samples.get(ip) or {}
        if tb.get("error"):
            intel_rows.append(
                {
                    "ip": ip,
                    "attack_type": sample.get("攻击类型", ""),
                    "verdict": sample.get("误报研判", ""),
                    "is_malicious": False,
                    "intel": f"查询失败：{tb['error']}",
                }
            )
            continue
        is_mal = bool(tb.get("is_malicious", False))
        if is_mal:
            malicious_ips.append(ip)
            any_malicious_highlight = True
        intel_rows.append(
            {
                "ip": ip,
                "attack_type": sample.get("攻击类型", ""),
                "verdict": sample.get("误报研判", ""),
                "is_malicious": is_mal,
                "intel": tb.get("formatted_reply") or "",
                "location": tb.get("归属地", ""),
                "severity": tb.get("威胁等级", ""),
            }
        )

    _emit(on_progress, stage="tool", status="done", tool="threatbook_api", message="③ 情报分析完成")
    _emit(
        on_progress,
        stage="playbook",
        status="done",
        message=f"③ 情报确认恶意 IP：{len(malicious_ips)} 个",
    )

    parts = [
        "【处置闭环】日志研判 → 情报分析 → 封禁确认",
        f"查询范围（按提示词）：时间窗 {window_desc}，条数上限 {limit}（实际命中 {len(records)} 条）",
        f"研判存在攻击行为的源 IP：{len(attack_ips)} 个；情报确认为恶意：{len(malicious_ips)} 个",
        "",
        "## 一、日志研判（存在攻击行为的源 IP）",
    ]
    for ip in attack_ips:
        rec = attack_samples[ip]
        parts.append(
            f"- {ip}｜类型：{rec.get('攻击类型', '') or '未知'}"
            f"｜误报研判：{rec.get('误报研判', '待核实')}"
            f"｜受害：{rec.get('受害IP', '') or '无'}"
        )

    parts.append("")
    parts.append("## 二、情报分析")
    for row in intel_rows:
        tag = "[恶意]" if row.get("is_malicious") else "[非恶意/未知]"
        parts.append(f"### {tag} {row['ip']}")
        if row.get("intel"):
            parts.append(row["intel"])
        else:
            parts.append(str(row.get("intel") or "无"))
        parts.append("")

    parts.append("## 三、封禁处置")
    if not malicious_ips:
        _emit(
            on_progress,
            stage="playbook",
            status="done",
            message="④ 无需封禁：无情报确认的恶意 IP",
        )
        parts.append(
            "经情报核实，上述攻击源均未命中「恶意 IP」，暂不进入封禁确认。"
            "如仍需人工封禁，请单独回复「确认封禁 <IP>，生产环境」。"
        )
        return {
            "reply": "\n".join(parts).strip(),
            "tool_steps": steps,
            "threat_intel": {"is_malicious": False, "highlight": False, "source": "dispose_playbook"},
            "block_result": None,
        }

    _emit(
        on_progress,
        stage="playbook",
        status="running",
        message=f"④ 询问封禁：发现 {len(malicious_ips)} 个恶意 IP，等待你确认",
    )
    parts.extend(
        [
            "以下 IP 同时满足：日志研判存在攻击行为 + 情报判定为恶意，建议封禁。",
            f"{_PENDING_MARKER}",
            f"待封禁恶意IP：{', '.join(malicious_ips)}",
            "",
            "是否对这些恶意 IP 执行封禁？",
            "请回复「是」或「确认封禁」（可注明生产/灾备）；取消则回复「否」。",
            "执行前请确认页面左下角已填写操作人。",
        ]
    )

    return {
        "reply": "\n".join(parts).strip(),
        "tool_steps": steps,
        "threat_intel": {
            "is_malicious": any_malicious_highlight,
            "highlight": any_malicious_highlight,
            "source": "dispose_playbook",
            "pending_block_ips": malicious_ips,
        },
        "block_result": None,
    }


def execute_playbook_confirmed_blocks(
    text: str,
    messages: Optional[List[dict]] = None,
    on_progress: ProgressCb = None,
) -> dict:
    ips = extract_ips(text) or extract_pending_block_ips(messages)
    if not ips:
        return {
            "reply": "【处置闭环】未找到待封禁 IP，请重新发起「日志研判-情报-封禁」流程。",
            "tool_steps": [],
            "block_result": None,
            "threat_intel": None,
        }

    # 「否」取消
    if re.search(r"^(否|不要|取消|算了)", (text or "").strip()):
        return {
            "reply": "【处置闭环】已取消封禁，未调用防火墙。",
            "tool_steps": [],
            "block_result": None,
            "threat_intel": None,
        }

    environment = parse_environment(text)
    _emit(
        on_progress,
        stage="tool",
        status="running",
        tool="firewall_api",
        message=f"正在对 {len(ips)} 个恶意 IP 执行封禁…",
    )

    result = firewall.block_ips_batch(ips=ips, environment=environment, confirmed=True)
    steps = [
        {
            "tool": "firewall_api",
            "arguments": {"ips": ips, "environment": environment, "confirmed": True},
            "result_preview": json.dumps(result, ensure_ascii=False)[:500],
            "result": result,
        }
    ]

    if result.get("error") or result.get("status") == "operator_required":
        reply = (
            f"【处置闭环】封禁未执行\n"
            f"失败原因：{result.get('error') or result.get('message') or '未知'}"
        )
        success = False
    else:
        lines = [
            f"【处置闭环·封禁结果】共 {len(ips)} 个 IP",
            result.get("message") or "",
            "",
        ]
        for item in result.get("results") or []:
            lines.append(format_block_reply(item))
            lines.append("")
        reply = "\n".join(lines).strip()
        success = bool(result.get("success_count", 0) == len(ips) and len(ips) > 0)

    _emit(on_progress, stage="tool", status="done", tool="firewall_api", message="防火墙封禁调用完成")
    return {
        "reply": reply,
        "tool_steps": steps,
        "block_result": {
            "success": success,
            "ips": ips,
            "environment": environment,
            "source": "dispose_playbook",
        },
        "threat_intel": None,
    }
