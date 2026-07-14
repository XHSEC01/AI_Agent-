import requests

from app.config import get_threatbook_config

IP_REPUTATION_URL = "https://api.threatbook.cn/v3/scene/ip_reputation"
IP_QUERY_URL = "https://api.threatbook.cn/v3/ip/query"


def _api_key() -> str:
    return get_threatbook_config().get("api_key", "")


def _extract_ip_block(data: dict, ip: str) -> dict:
    if not isinstance(data, dict):
        return {}
    if ip in data:
        return data[ip] if isinstance(data[ip], dict) else {}
    for key, val in data.items():
        if key.replace(" ", "") == ip and isinstance(val, dict):
            return val
    if len(data) == 1:
        val = next(iter(data.values()))
        return val if isinstance(val, dict) else {}
    return {}


def _format_location(block: dict) -> str:
    basic = block.get("basic") or {}
    location = basic.get("location") or {}
    if isinstance(location, dict):
        parts = [location.get("country"), location.get("province"), location.get("city")]
        text = " ".join(str(p) for p in parts if p)
        if text:
            return text
    for key in ("country", "province", "city", "location"):
        if block.get(key):
            return str(block.get(key))
    return "未知"


def _format_judgments(block: dict) -> str:
    judgments = block.get("judgments") or block.get("tags") or []
    if isinstance(judgments, str):
        judgments = [judgments]
    items = [str(j).strip() for j in judgments if j]
    return "、".join(items) if items else "无"


def _build_formatted_reply(summary: dict) -> str:
    prefix = "[恶意] " if summary.get("is_malicious") else ""
    lines = [
        f"{prefix}IP：{summary['ip']}",
        f"是否恶意：{summary['是否恶意']}",
        f"威胁等级：{summary['威胁等级']}",
        f"置信度：{summary['置信度']}",
        f"归属地：{summary['归属地']}",
        f"标签：{summary['标签']}",
    ]
    return "\n".join(lines)


def summarize_ip_intel(ip_address: str, raw: dict) -> dict:
    if raw.get("error"):
        return {"ip": ip_address, "error": raw["error"], "highlight": False}

    if raw.get("response_code", 0) != 0:
        return {
            "ip": ip_address,
            "error": raw.get("verbose_msg") or "威胁情报查询失败",
            "highlight": False,
        }

    block = _extract_ip_block(raw.get("data", {}), ip_address)
    severity = str(block.get("severity") or "未知")
    confidence = str(block.get("confidence_level") or "未知")
    is_mal = bool(block.get("is_malicious", False))
    location = _format_location(block)
    judgments = _format_judgments(block)

    summary = {
        "ip": ip_address,
        "是否恶意": "是" if is_mal else "否",
        "is_malicious": is_mal,
        "highlight": is_mal,
        "威胁等级": severity,
        "置信度": confidence,
        "归属地": location,
        "标签": judgments,
        # 兼容旧字段名
        "信誉等级": severity,
        "formatted_reply": "",
    }
    summary["formatted_reply"] = _build_formatted_reply(summary)
    return summary


def query_ip_reputation(ip_address: str) -> dict:
    """查询 IP 威胁信誉，返回微步精简结论（含 formatted_reply，请原样引用）。"""
    api_key = _api_key()
    if not api_key:
        return {"error": "未配置 ThreatBook API Key，请在 config.json 的 threatbook.api_key 中填写"}

    params = {"apikey": api_key, "resource": ip_address, "lang": "zh"}
    try:
        resp = requests.get(IP_REPUTATION_URL, params=params, timeout=30)
        resp.raise_for_status()
        raw = resp.json()
        summary = summarize_ip_intel(ip_address, raw)
        if summary.get("error"):
            return summary
        return summary
    except Exception as e:
        return {"error": f"查询 IP 信誉失败: {e}", "ip": ip_address}


def query_ip_details(ip_address: str) -> dict:
    """查询 IP 详细信息；无权限时回退到 ip_reputation 接口。"""
    api_key = _api_key()
    if not api_key:
        return {"error": "未配置 ThreatBook API Key"}

    params = {"apikey": api_key, "resource": ip_address, "lang": "zh"}
    try:
        resp = requests.get(IP_QUERY_URL, params=params, timeout=30)
        resp.raise_for_status()
        raw = resp.json()
        if raw.get("response_code", 0) != 0:
            return query_ip_reputation(ip_address)
        summary = summarize_ip_intel(ip_address, raw)
        if summary.get("error"):
            return query_ip_reputation(ip_address)
        return summary
    except Exception as e:
        return {"error": f"查询 IP 详情失败: {e}", "ip": ip_address}
