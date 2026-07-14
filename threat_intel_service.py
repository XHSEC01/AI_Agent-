"""威胁情报服务：数据仅来自微步 API，禁止 LLM 编造。"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from app.tools import threatbook

IP_RE = re.compile(r"(?<!\d)(\d{1,3}(?:\.\d{1,3}){3})(?!\d)")

_INTEL_KEYWORDS = (
    "威胁情报",
    "威胁 intel",
    "是否恶意",
    "是不是恶意",
    "是恶意的",
    "真的是恶意",
    "真是恶意",
    "恶意吗",
    "恶意ip",
    "恶意 ip",
    "查情报",
    "微步",
    "信誉",
    "归属地",
    "threat",
    "情报怎么样",
    "情报如何",
    "是否为恶意",
)

_SOC_KEYWORDS = ("攻击日志", "成功日志", "soc", "攻击记录", "攻击成功", "受害", "告警")

_ZABBIX_KEYWORDS = ("zabbix", "cpu", "内存", "监控", "流量")


def extract_ips(text: str) -> List[str]:
    return list(dict.fromkeys(IP_RE.findall(text or "")))


def needs_threatbook(text: str) -> bool:
    ips = extract_ips(text)
    if not ips:
        return False
    lower = (text or "").lower()
    if any(k in lower for k in _INTEL_KEYWORDS):
        return True
    if "封禁" in text:
        return True
    if any(k in text for k in ("全面分析", "【深度分析", "分析一下")):
        return True
    if re.search(r"分析[^\n]{0,20}\d{1,3}(?:\.\d{1,3}){3}", text):
        return True
    return False


def is_threatbook_only(text: str) -> bool:
    """仅查威胁情报：直连微步，不调用 LLM。"""
    if not needs_threatbook(text):
        return False
    lower = (text or "").lower()
    if any(k in lower for k in _SOC_KEYWORDS):
        if not any(k in text for k in ("威胁情报", "微步", "是否恶意", "恶意ip", "恶意 ip", "信誉", "归属")):
            return False
    if any(k in lower for k in _ZABBIX_KEYWORDS):
        return False
    if "封禁" in text and not any(k in text for k in ("威胁情报", "微步", "是否恶意", "恶意")):
        return False
    return True


def _tool_step(ip: str, result: dict, preview_len: int = 200) -> dict:
    preview = json.dumps(result, ensure_ascii=False, default=str)
    if len(preview) > preview_len:
        preview = preview[:preview_len] + "..."
    return {
        "tool": "threatbook_api",
        "arguments": {"ip_address": ip, "source": "microstep_api"},
        "result_preview": preview,
    }


def build_intel_response(ip: str) -> dict:
    """调用微步 API 并构造聊天响应片段。"""
    result = threatbook.query_ip_reputation(ip)
    if result.get("error"):
        return {
            "reply": f"【微步威胁情报】查询失败：{result['error']}",
            "tool_steps": [_tool_step(ip, result)],
            "threat_intel": None,
        }
    return {
        "reply": result["formatted_reply"],
        "tool_steps": [_tool_step(ip, result)],
        "threat_intel": {
            "is_malicious": bool(result.get("is_malicious", False)),
            "highlight": bool(result.get("is_malicious", False)),
            "source": "threatbook_api",
        },
    }


def strip_llm_threat_claims(text: str) -> str:
    """去掉 LLM 自行编写的威胁情报段落，保留 SOC/监控/封禁流程说明。"""
    if not text or not text.strip():
        return ""
    kept: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            if kept and kept[-1] != "":
                kept.append("")
            continue
        if any(
            k in s
            for k in (
                "微步",
                "威胁情报",
                "是否恶意",
                "信誉等级",
                "威胁等级",
                "归属地",
                "ThreatBook",
                "标记为恶意",
                "被标记为恶意",
                "置信度为",
                "置信度：高",
                "来自美国",
                "来自美",
            )
        ):
            continue
        if re.search(r"建议.{0,6}封禁", s) and "攻击" not in s and "SOC" not in s:
            continue
        kept.append(line)
    return "\n".join(kept).strip()


def enforce_threatbook_api(
    user_input: str,
    llm_reply: str,
) -> Tuple[str, Optional[dict], List[dict]]:
    """
    强制威胁情报段来自微步 API。
    返回 (最终回复, threat_intel 元数据, 附加 tool_steps)。
    """
    if not needs_threatbook(user_input):
        return llm_reply, None, []

    ip = extract_ips(user_input)[0]
    payload = build_intel_response(ip)
    intel_text = payload["reply"]
    meta = payload["threat_intel"]
    steps = payload["tool_steps"]

    if is_threatbook_only(user_input):
        return intel_text, meta, steps

    soc_part = strip_llm_threat_claims(llm_reply)
    if soc_part:
        return f"{intel_text}\n\n【SOC/其他分析】\n{soc_part}", meta, steps
    return intel_text, meta, steps
