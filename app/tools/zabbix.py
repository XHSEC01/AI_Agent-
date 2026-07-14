import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

import requests

from app.config import get_zabbix_config

ITEM_LABELS = {
    "enterprises.32328.6.1.10.1.2.0": "CPU 使用率",
    "enterprises.32328.6.1.10.3.2.0": "内存使用率",
    "net.if.in[eth0]": "接口 eth0 入流量",
    "net.if.out[eth0]": "接口 eth0 出流量",
    "system.cpu.util[swCpuUsage.0]": "CPU 使用率 (引擎0)",
    "system.cpu.util[swCpuUsage.1]": "CPU 使用率 (引擎1)",
    "vm.memory.pused[swMemUsage.0]": "内存使用率 (引擎0)",
    "vm.memory.pused[swMemUsage.1]": "内存使用率 (引擎1)",
}

CPU_KEYS = {"enterprises.32328.6.1.10.1.2.0"}
MEMORY_KEYS = {"enterprises.32328.6.1.10.3.2.0"}


def _safe_float(value, default=None):
    if value is None:
        return default
    try:
        text = str(value).strip()
        if not text:
            return default
        return float(text)
    except (TypeError, ValueError):
        return default


def _filter_metric_items(items: List[dict]) -> List[dict]:
    """优先返回已知监控项，避免文本类杂项导致解析失败。"""
    known = [item for item in items if item["key_"] in ITEM_LABELS]
    if known:
        return known

    useful = []
    for item in items:
        key = item["key_"]
        if _metric_type(key):
            useful.append(item)
            continue
        if key.startswith(("net.if.in[", "net.if.out[")):
            if any(x in key for x in ("discards", "errors", "speed", "status", "type")):
                continue
            useful.append(item)
    return useful


def _default_threshold() -> float:
    cfg = get_zabbix_config()
    return float(cfg.get("cpu_memory_threshold", 80))


def _rpc(method: str, params: dict, auth: Optional[str] = None) -> dict:
    cfg = get_zabbix_config()
    payload = {
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1,
        "auth": auth,
    }
    resp = requests.post(
        cfg.get("url", ""),
        data=json.dumps(payload),
        headers={"Content-Type": "application/json-rpc"},
        timeout=30,
    )
    return resp.json()


def _login() -> str:
    cfg = get_zabbix_config()
    result = _rpc("user.login", {"user": cfg.get("user"), "password": cfg.get("password")})
    return result["result"]


def _get_host(auth: str, ip_address: str) -> Optional[dict]:
    hosts = _rpc(
        "host.get",
        {"output": ["hostid", "host"], "filter": {"ip": [ip_address]}},
        auth,
    )["result"]
    return hosts[0] if hosts else None


def _get_items(auth: str, host_id: str) -> List[dict]:
    return _rpc(
        "item.get",
        {
            "output": ["itemid", "key_", "lastvalue", "lastclock", "units", "name"],
            "hostids": host_id,
            "sortfield": "name",
        },
        auth,
    )["result"]


def _history_stats(auth: str, item_id: str, hours: float) -> dict:
    now = datetime.now()
    time_from = int((now - timedelta(hours=hours)).timestamp())
    time_till = int(now.timestamp())
    history = _rpc(
        "history.get",
        {
            "output": "extend",
            "history": 0,
            "itemids": item_id,
            "time_from": time_from,
            "time_till": time_till,
            "sortfield": "clock",
            "sortorder": "DESC",
        },
        auth,
    ).get("result", [])

    if not history:
        return {"avg": None, "max": None, "min": None, "samples": 0}

    values = [_safe_float(d["value"]) for d in history]
    values = [v for v in values if v is not None]
    if not values:
        return {"avg": None, "max": None, "min": None, "samples": 0}

    return {
        "avg": round(sum(values) / len(values), 2),
        "max": round(max(values), 2),
        "min": round(min(values), 2),
        "samples": len(values),
    }


def _metric_type(key: str) -> Optional[str]:
    if key in CPU_KEYS or "cpu" in key.lower():
        return "cpu"
    if key in MEMORY_KEYS or "memory" in key.lower() or "mem" in key.lower():
        return "memory"
    return None


def _find_metric_items(items: List[dict]) -> Tuple[Optional[dict], Optional[dict]]:
    cpu_item = None
    mem_item = None
    for item in items:
        mtype = _metric_type(item["key_"])
        if mtype == "cpu" and cpu_item is None:
            cpu_item = item
        elif mtype == "memory" and mem_item is None:
            mem_item = item
    return cpu_item, mem_item


def _build_metric(name: str, item: Optional[dict], stats: dict, threshold: float) -> dict:
    if not item:
        return {
            "name": name,
            "found": False,
            "status": "未知",
            "alerts": [f"未找到{name}监控项"],
        }

    current_raw = _safe_float(item.get("lastvalue"))
    if current_raw is None:
        return {
            "name": name,
            "found": True,
            "current": item.get("lastvalue"),
            "status": "未知",
            "alerts": [f"{name} 当前值为非数值: {item.get('lastvalue')}"],
        }

    current = round(current_raw, 2)
    avg = stats.get("avg")
    max_val = stats.get("max")

    alerts = []
    if current > threshold:
        alerts.append(f"{name} 当前值 {current}% 超过阈值 {threshold}%")
    if avg is not None and avg > threshold:
        alerts.append(f"{name} 平均值 {avg}% 超过阈值 {threshold}%")
    if max_val is not None and max_val > threshold:
        alerts.append(f"{name} 峰值 {max_val}% 超过阈值 {threshold}%")

    status = "异常" if alerts else "正常"

    return {
        "name": name,
        "found": True,
        "current": current,
        "avg": avg,
        "max": max_val,
        "min": stats.get("min"),
        "samples": stats.get("samples", 0),
        "unit": "%",
        "threshold": threshold,
        "status": status,
        "alerts": alerts,
    }


def get_zabbix_cpu_memory(
    ip_address: str,
    hours: float = 24,
    threshold: float = 0,
) -> dict:
    """
    查询主机 CPU/内存当前值、平均值，并在超过阈值（默认80%）时标记异常。
    """
    if threshold <= 0:
        threshold = _default_threshold()

    try:
        auth = _login()
        host = _get_host(auth, ip_address)
        if not host:
            return {"error": "未找到该主机", "host_ip": ip_address}

        items = _get_items(auth, host["hostid"])
        cpu_item, mem_item = _find_metric_items(items)

        cpu_stats = _history_stats(auth, cpu_item["itemid"], hours) if cpu_item else {}
        mem_stats = _history_stats(auth, mem_item["itemid"], hours) if mem_item else {}

        cpu = _build_metric("CPU", cpu_item, cpu_stats, threshold)
        memory = _build_metric("内存", mem_item, mem_stats, threshold)

        all_alerts = cpu.get("alerts", []) + memory.get("alerts", [])
        has_alert = len(all_alerts) > 0

        return {
            "host_ip": ip_address,
            "host_name": host["host"],
            "hours": hours,
            "threshold_percent": threshold,
            "cpu": cpu,
            "memory": memory,
            "has_alert": has_alert,
            "alerts": all_alerts,
            "summary": (
                f"存在异常：{'; '.join(all_alerts)}"
                if has_alert
                else f"CPU/内存在过去 {hours}h 内均未超过 {threshold}% 阈值，状态正常"
            ),
        }
    except Exception as e:
        return {"error": str(e), "host_ip": ip_address}


def _format_item(item: dict, history: Optional[list] = None, threshold: float = 0) -> dict:
    key = item["key_"]
    value = item["lastvalue"]
    units = item.get("units", "")
    label = ITEM_LABELS.get(key, key)
    numeric_value = _safe_float(value)

    if numeric_value is None:
        return {
            "description": label,
            "value": str(value).strip(),
            "units": units,
            "max_24h": "N/A",
            "status": "未知",
        }

    if "流量" in label and units == "Bps":
        value = f"{numeric_value / (1024 * 1024):.2f}"
        units = "Mbps"
    elif units == "%" or "%" in label or _metric_type(key):
        value = f"{numeric_value}%"

    max_value = "N/A"
    avg_value = "N/A"
    alert = None
    if history:
        vals = [_safe_float(d["value"]) for d in history]
        vals = [v for v in vals if v is not None]
        if vals:
            max_val = max(vals)
            avg_val = sum(vals) / len(vals)
            if "流量" in label:
                max_value = f"{max_val / (1024 * 1024):.2f} Mbps"
                avg_value = max_value
            else:
                max_value = f"{max_val:.2f}%"
                avg_value = f"{avg_val:.2f}%"
                if threshold > 0 and avg_val > threshold:
                    alert = f"{label} 平均值 {avg_val:.2f}% 超过阈值 {threshold}%"

    if threshold > 0 and _metric_type(key) and numeric_value > threshold:
        alert = f"{label} 当前值 {numeric_value:.2f}% 超过阈值 {threshold}%"

    result = {"description": label, "value": value, "units": units, "max_24h": max_value}
    if avg_value != "N/A":
        result["avg"] = avg_value
    if alert:
        result["alert"] = alert
        result["status"] = "异常"
    elif _metric_type(key):
        result["status"] = "正常"
    return result


def get_zabbix_data(ip_address: str) -> dict:
    """根据 IP 获取 Zabbix 主机最新监控数据。"""
    threshold = _default_threshold()
    try:
        auth = _login()
        host = _get_host(auth, ip_address)
        if not host:
            return {"error": "未找到该主机", "host_ip": ip_address}

        items = _filter_metric_items(_get_items(auth, host["hostid"]))
        data = [_format_item(item, threshold=threshold) for item in items]
        alerts = [d["alert"] for d in data if d.get("alert")]
        return {
            "host_ip": ip_address,
            "host_name": host["host"],
            "threshold_percent": threshold,
            "data": data,
            "has_alert": bool(alerts),
            "alerts": alerts,
        }
    except Exception as e:
        return {"error": str(e), "host_ip": ip_address}


def get_zabbix_max_data(ip_address: str) -> dict:
    """根据 IP 获取 Zabbix 监控项过去 24 小时峰值与平均值。"""
    threshold = _default_threshold()
    try:
        auth = _login()
        host = _get_host(auth, ip_address)
        if not host:
            return {"error": "未找到该主机", "host_ip": ip_address}

        items = _filter_metric_items(_get_items(auth, host["hostid"]))
        now = datetime.now()
        time_from = int((now - timedelta(days=1)).timestamp())
        time_till = int(now.timestamp())
        formatted = []
        alerts = []
        for item in items:
            history = _rpc(
                "history.get",
                {
                    "output": "extend",
                    "history": 0,
                    "itemids": item["itemid"],
                    "time_from": time_from,
                    "time_till": time_till,
                    "sortfield": "clock",
                    "sortorder": "DESC",
                },
                auth,
            ).get("result", [])
            entry = _format_item(item, history or None, threshold=threshold)
            formatted.append(entry)
            if entry.get("alert"):
                alerts.append(entry["alert"])

        return {
            "host_ip": ip_address,
            "host_name": host["host"],
            "threshold_percent": threshold,
            "data": formatted,
            "has_alert": bool(alerts),
            "alerts": alerts,
        }
    except Exception as e:
        return {"error": str(e), "host_ip": ip_address}
