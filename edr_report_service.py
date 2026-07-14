"""EDR 告警报告：直连云眼 API 格式化输出，禁止 LLM 省略告警字段。"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Sequence, Tuple

from app.tools import edr

_EDR_HINTS = ("EDR", "edr", "云眼", "信舱", "主机安全", "安全狗")
_SHELL_HINTS = ("反弹", "shell反弹", "反弹shell", "反弹 Shell", "reboundshell", "ReboundShell")
_WEBSHELL_HINTS = ("webshell", "WebShell", "网页后门", "web后门")


def parse_time_window_hours(text: str) -> Optional[float]:
    t = text or ""
    m = re.search(r"(\d+)\s*分钟", t)
    if m:
        return max(1 / 60.0, int(m.group(1)) / 60.0)
    if "半小时" in t:
        return 0.5
    m = re.search(r"(\d+(?:\.\d+)?)\s*小时", t)
    if m:
        return float(m.group(1))
    if re.search(r"最近\s*1\s*小时|1\s*小时", t):
        return 1.0
    if "24小时" in t or "24 小时" in t:
        return 24.0
    return None


def _wanted_types(text: str) -> List[str]:
    t = text or ""
    wants: List[str] = []
    if any(k.lower() in t.lower() or k in t for k in _SHELL_HINTS) or "shell" in t.lower():
        # 「shell反弹」「反弹shell」等
        if any(k in t for k in ("反弹", "Rebound", "rebound")) or "shell" in t.lower():
            wants.append("shell")
    if any(k.lower() in t.lower() or k in t for k in _WEBSHELL_HINTS):
        wants.append("webshell")
    if not wants:
        wants = ["shell", "webshell"]
    return wants


def is_edr_alert_query(text: str) -> bool:
    t = text or ""
    if not any(k in t for k in _EDR_HINTS):
        # 允许直接说「检索最近1小时反弹shell和webshell」
        if not (any(k in t for k in _SHELL_HINTS + _WEBSHELL_HINTS) or "shell" in t.lower()):
            return False
    has_alert = any(
        k in t
        for k in (
            "告警",
            "检索",
            "查询",
            "最近",
            *_SHELL_HINTS,
            *_WEBSHELL_HINTS,
        )
    ) or "shell" in t.lower()
    if not has_alert:
        return False
    return parse_time_window_hours(t) is not None or any(
        k in t for k in ("最近", "1小时", "半小时", "分钟")
    )


def _format_shell_line(idx: int, rec: dict) -> str:
    lines = [
        f"### 反弹Shell {idx}",
        f"- 主机IP：{rec.get('主机IP', '')}",
        f"- 内网IP：{rec.get('内网IP', '')}",
        f"- 类型：{rec.get('类型', '')}",
        f"- 进程路径：{rec.get('进程路径', '')}",
        f"- 进程参数：{rec.get('进程参数', '')}",
        f"- 反弹地址：{rec.get('反弹地址', '')}",
        f"- 发现时间：{rec.get('发现时间', '')}",
        f"- 最近发现：{rec.get('最近发现', '')}",
        f"- 出现次数：{rec.get('出现次数', '')}",
        f"- 来源：{rec.get('来源', '')}",
    ]
    if rec.get("威胁说明"):
        lines.append(f"- 威胁说明：{rec.get('威胁说明')}")
    if rec.get("处置建议"):
        lines.append(f"- 处置建议：{rec.get('处置建议')}")
    return "\n".join(lines)


def _format_webshell_line(idx: int, rec: dict) -> str:
    lines = [
        f"### WebShell {idx}",
        f"- 主机IP：{rec.get('主机IP', '')}",
        f"- 内网IP：{rec.get('内网IP', '')}",
        f"- 类型：{rec.get('类型', '')}",
        f"- 路径：{rec.get('路径', '')}",
        f"- Hash：{rec.get('Hash', '')}",
        f"- 发现时间：{rec.get('发现时间', '')}",
        f"- 最近发现：{rec.get('最近发现', '')}",
        f"- 出现次数：{rec.get('出现次数', '')}",
    ]
    if rec.get("威胁说明"):
        lines.append(f"- 威胁说明：{rec.get('威胁说明')}")
    if rec.get("处置建议"):
        lines.append(f"- 处置建议：{rec.get('处置建议')}")
    return "\n".join(lines)


def format_edr_reply(data: dict) -> str:
    if data.get("error") and not data.get("sections"):
        return f"【EDR 查询失败】{data['error']}"

    hours = data.get("hours", 1)
    window = f"{int(hours * 60)} 分钟" if hours < 1 else f"{hours} 小时"
    parts = [
        f"【EDR 告警报告】最近 {window} 共 {data.get('total', 0)} 条"
        f"（反弹Shell {data.get('shell_total', 0)} / WebShell {data.get('webshell_total', 0)}）",
        f"数据来源：{data.get('source', '信舱云主机安全')}",
        "",
    ]

    for err in data.get("errors") or []:
        parts.append(f"[!] {err}")
        parts.append("")

    for section in data.get("sections") or []:
        atype = section.get("alert_type")
        records = section.get("records") or []
        if atype == "rebound_shell":
            parts.append(f"## 反弹 Shell（{len(records)}）")
            parts.append(f"接口：`{section.get('api', '')}`")
            parts.append("")
            if not records:
                parts.append("未发现反弹 Shell 告警。")
                parts.append("")
            for i, rec in enumerate(records, 1):
                parts.append(_format_shell_line(i, rec))
                parts.append("")
        elif atype == "webshell":
            parts.append(f"## WebShell（{len(records)}）")
            parts.append(f"接口：`{section.get('api', '')}`")
            parts.append("")
            if not records:
                parts.append("未发现 WebShell 告警。")
                parts.append("")
            for i, rec in enumerate(records, 1):
                parts.append(_format_webshell_line(i, rec))
                parts.append("")

    parts.append("说明：以上来自 EDR 云眼 API 实查结果，请结合主机侧处置。")
    return "\n".join(parts).strip()


def execute_edr_alerts(text: str, limit: int = 50) -> dict:
    hours = parse_time_window_hours(text) or 1.0
    types = _wanted_types(text)
    result = edr.edr_alerts(hours=hours, alert_types=types, limit=limit)
    return {
        "reply": format_edr_reply(result),
        "tool_steps": [
            {
                "tool": "edr_api",
                "arguments": {
                    "action": "edr_alerts",
                    "hours": hours,
                    "alert_types": types,
                },
                "result_preview": json.dumps(result, ensure_ascii=False)[:500],
                "result": result,
            }
        ],
    }


def enforce_edr_report(
    user_input: str,
    llm_reply: str,
    intermediate_steps: list,
) -> Tuple[str, List[dict]]:
    if is_edr_alert_query(user_input):
        payload = execute_edr_alerts(user_input)
        return payload["reply"], payload["tool_steps"]

    for action, observation in reversed(intermediate_steps or []):
        if getattr(action, "tool", "") not in ("edr_alerts", "edr_api"):
            continue
        try:
            parsed = observation if isinstance(observation, dict) else json.loads(observation)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(parsed, dict) and (
            "sections" in parsed or parsed.get("alert_type") or "records" in parsed
        ):
            return format_edr_reply(parsed), [
                {
                    "tool": "edr_api",
                    "arguments": {},
                    "result_preview": json.dumps(parsed, ensure_ascii=False)[:500],
                    "result": parsed,
                }
            ]

    return llm_reply, []
