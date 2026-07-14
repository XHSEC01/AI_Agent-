"""SOC 报告：由工具结果直接格式化输出，禁止 LLM 省略误报研判/数据包。"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from app.threat_intel_service import extract_ips
from app.tools import soc

_SOC_SUCCESS_HINTS = (
    "攻击成功",
    "成功日志",
    "成功事件",
    "成功记录",
    "成功攻击",
    "1小时攻击成功",
)

_SOC_IP_HINTS = ("攻击记录", "攻击日志", "有成功", "成功日志", "威胁攻击")

_CN_NUM = {
    "一": 1,
    "两": 2,
    "二": 2,
    "三": 3,
    "五": 5,
    "十": 10,
}


def parse_record_limit(text: str) -> Optional[int]:
    """从提示词解析条数：最近1条 / 最近十条 / 最新一条 等。"""
    t = text or ""
    if re.search(r"(最近|最新)\s*(一|1)\s*条|(最近|最新)一条", t):
        return 1
    m = re.search(r"(最近|最新)\s*(\d+)\s*条", t)
    if m:
        return max(1, min(100, int(m.group(2))))
    m = re.search(r"(最近|最新)\s*([一两二三五十])\s*条", t)
    if m:
        return _CN_NUM.get(m.group(2), 1)
    m = re.search(r"(?:查|拉取|输出|取)\s*(\d+)\s*条", t)
    if m:
        return max(1, min(100, int(m.group(1))))
    return None


def parse_time_window_hours(text: str) -> Optional[float]:
    """从提示词解析时间窗；不会把「最近1条」误当成 1 小时。"""
    t = text or ""
    # 先排除「N条」，避免「最近1条」被其它规则干扰
    m = re.search(r"(\d+)\s*分钟", t)
    if m:
        return max(1 / 60.0, int(m.group(1)) / 60.0)
    if "半小时" in t:
        return 0.5
    m = re.search(r"(\d+(?:\.\d+)?)\s*小时", t)
    if m:
        return float(m.group(1))
    if "24小时" in t or "24 小时" in t:
        return 24.0
    # 仅当明确写出「小时」时认 1 小时（上面已覆盖）；不再对裸「最近」猜 1h
    return None


def parse_query_scope(
    text: str,
    default_hours: float = 1.0,
    default_limit: int = 30,
) -> Dict[str, float]:
    """
    按提示词同时解析时间窗与条数。
    - 只说「最近10条」：窗口默认 24 小时，limit=10
    - 只说「最近半小时」：hours=0.5，limit 用默认
    - 两者都说：都按提示词来
    """
    hours = parse_time_window_hours(text)
    limit = parse_record_limit(text)
    if hours is None and limit is not None:
        hours = 24.0
    elif hours is None:
        hours = default_hours
    if limit is None:
        limit = default_limit
    return {"hours": float(hours), "limit": int(limit)}


def is_soc_success_window_query(text: str) -> bool:
    if not any(k in (text or "") for k in _SOC_SUCCESS_HINTS):
        return False
    # 处置闭环由专用路径处理，避免只出 SOC 报告
    if any(
        k in (text or "")
        for k in (
            "处置闭环",
            "研判到封禁",
            "询问是否封禁",
            "恶意IP确认",
            "恶意ip确认",
            "研判-情报-封禁",
            "研判→情报",
            "日志研判",
            "闭环处置",
            "一键处置",
        )
    ):
        return False
    if parse_time_window_hours(text) is not None or parse_record_limit(text) is not None:
        return True
    return any(k in text for k in ("最近", "半小时", "分钟", "小时"))


def is_soc_ip_attack_query(text: str) -> bool:
    if not extract_ips(text):
        return False
    return any(k in (text or "") for k in _SOC_IP_HINTS)


def _parse_observation(observation: Any) -> Optional[dict]:
    if isinstance(observation, dict):
        return observation
    if isinstance(observation, str):
        try:
            parsed = json.loads(observation)
            return parsed if isinstance(parsed, dict) else None
        except (json.JSONDecodeError, TypeError):
            return None
    return None


def _format_record(idx: int, rec: dict) -> str:
    lines = [
        f"### 记录 {idx}",
        f"- 源IP（sip）：{rec.get('源IP', '') or '无'}",
        f"- 目的IP（dip）：{rec.get('目的IP', '') or '无'}",
        f"- 攻击IP：{rec.get('攻击IP', '') or '无'}",
        f"- 受害IP：{rec.get('受害IP', '') or '无'}",
        f"- 攻击类型：{rec.get('攻击类型', '')}",
        f"- 攻击结果：{rec.get('攻击结果', '')}",
        f"- 时间：{rec.get('时间', '')}",
    ]
    if rec.get("失陷状态"):
        lines.append(f"- 失陷状态：{rec.get('失陷状态')}")
    if rec.get("出现次数"):
        lines.append(f"- 出现次数：{rec.get('出现次数')}")
    if rec.get("威胁类型"):
        lines.append(f"- 威胁类型：{rec.get('威胁类型')}")
    lines.extend(
        [
            f"- 攻击数据包：\n{rec.get('攻击数据包', '无')}",
            f"- 响应数据包：\n{rec.get('响应数据包', '无')}",
            f"- 误报研判：{rec.get('误报研判', '待核实')}（置信度：{rec.get('置信度', '低')}）",
            f"- 误报分析依据：{rec.get('误报分析依据', rec.get('AI误报分析', '无'))}",
        ]
    )
    if rec.get("IP情报"):
        lines.append(f"- IP情报：{rec.get('IP情报')}")
    if rec.get("AI研判结果"):
        lines.append(f"- 处置建议：{rec.get('AI研判结果')}")
    return "\n".join(lines)


def format_soc_tool_reply(data: dict) -> str:
    if data.get("error"):
        return f"【SOC 查询失败】{data['error']}"

    if "total_success" in data or ("hours" in data and "dev_ip" in data):
        return _format_success_attacks_reply(data)

    if "sip" in data and "records" in data:
        return _format_threat_reply(data)

    return json.dumps(data, ensure_ascii=False, indent=2)


def _format_success_attacks_reply(data: dict) -> str:
    hours = data.get("hours", 1)
    window = f"{int(hours * 60)} 分钟" if hours < 1 else f"{hours} 小时"
    total = data.get("total_success", len(data.get("records", [])))
    fp = data.get("false_positive_stats") or {}
    fp_line = (
        f"疑似误报 {fp.get('疑似误报', 0)} / "
        f"实锤 {fp.get('实锤攻击', 0)} / "
        f"待核实 {fp.get('待核实', 0)}"
    )

    if total == 0:
        return f"【SOC 攻击成功报告】最近 {window} 内未发现攻击成功记录。"

    parts = [
        f"【SOC 攻击成功报告】最近 {window} 共 {total} 条攻击成功（{fp_line}）",
        f"数据来源：{data.get('source') or 'NGSOC'}",
        "",
    ]
    for i, rec in enumerate(data.get("records") or [], 1):
        parts.append(_format_record(i, rec))
        parts.append("")

    parts.append(
        "说明：以上误报研判与数据包分析来自 SOC 请求/响应字段自动分析，请据此处置。"
    )
    return "\n".join(parts).strip()


def _format_threat_reply(data: dict) -> str:
    parts = [data.get("summary") or data.get("message") or "【SOC IP 攻击报告】", ""]
    for i, rec in enumerate(data.get("records") or [], 1):
        parts.append(_format_record(i, rec))
        parts.append("")
    if not data.get("records"):
        parts.append("未匹配到记录。")
    return "\n".join(parts).strip()


def execute_soc_success_window(text: str, limit: int = 20) -> dict:
    scope = parse_query_scope(text, default_hours=1.0, default_limit=limit)
    hours = scope["hours"]
    limit = int(scope["limit"])
    dev_ip = ""
    m = re.search(r"探针\s*(\d{1,3}(?:\.\d{1,3}){3})", text)
    if m:
        dev_ip = m.group(1)
    result = soc.soc_success_attacks(hours=hours, dev_ip=dev_ip, limit=limit)
    return {
        "reply": format_soc_tool_reply(result),
        "tool_steps": [
            {
                "tool": "soc_api",
                "arguments": {
                    "action": "soc_success_attacks",
                    "hours": hours,
                    "limit": limit,
                    "dev_ip": dev_ip,
                },
                "result_preview": json.dumps(result, ensure_ascii=False)[:500],
                "result": result,
            }
        ],
    }


def execute_soc_ip_attack(text: str, limit: int = 10) -> dict:
    ip = extract_ips(text)[0]
    days = 7.0
    m = re.search(r"(\d+)\s*天", text)
    if m:
        days = float(m.group(1))
    result = soc.soc_threat(sip=ip, days=days, result_filter="success", limit=limit)
    return {
        "reply": format_soc_tool_reply(result),
        "tool_steps": [
            {
                "tool": "soc_api",
                "arguments": {"action": "soc_threat", "sip": ip, "days": days},
                "result_preview": json.dumps(result, ensure_ascii=False)[:500],
                "result": result,
            }
        ],
    }


def _extract_soc_from_steps(intermediate_steps: list) -> Optional[dict]:
    for action, observation in reversed(intermediate_steps or []):
        if action.tool not in ("soc_success_attacks", "soc_threat", "soc_api"):
            continue
        parsed = _parse_observation(observation)
        if parsed:
            return parsed
    return None


def enforce_soc_report(
    user_input: str,
    llm_reply: str,
    intermediate_steps: list,
) -> Tuple[str, List[dict]]:
    if is_soc_success_window_query(user_input):
        payload = execute_soc_success_window(user_input)
        return payload["reply"], payload["tool_steps"]

    if is_soc_ip_attack_query(user_input) and not is_soc_success_window_query(user_input):
        payload = execute_soc_ip_attack(user_input)
        return payload["reply"], payload["tool_steps"]

    api_result = _extract_soc_from_steps(intermediate_steps)
    if api_result and api_result.get("records") is not None:
        formatted = format_soc_tool_reply(api_result)
        tool = "soc_api"
        for action, _ in intermediate_steps or []:
            if action.tool in ("soc_success_attacks", "soc_threat"):
                tool = action.tool
                break
        return formatted, [
            {
                "tool": tool,
                "arguments": {},
                "result_preview": json.dumps(api_result, ensure_ascii=False)[:500],
                "result": api_result,
            }
        ]

    generic_patterns = (
        "建议加强安全防护",
        "修复相关漏洞",
        "监控相关IP",
        "建议加强安全防护措施",
    )
    if any(p in (llm_reply or "") for p in generic_patterns) and not api_result:
        if is_soc_success_window_query(user_input) or is_soc_ip_attack_query(user_input):
            payload = (
                execute_soc_success_window(user_input)
                if is_soc_success_window_query(user_input)
                else execute_soc_ip_attack(user_input)
            )
            return (
                "【系统提示】模型输出过于简略，已改用 SOC 工具完整报告。\n\n" + payload["reply"],
                payload["tool_steps"],
            )

    return llm_reply, []
