import json
import re
from typing import Dict, List, Optional

import requests

from app.audit import record_block
from app.config import get_audit_config, get_firewall_config
from app.request_context import get_client_ip, get_operator

requests.packages.urllib3.disable_warnings()

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)

ENV_LABELS = {
    "prod": "生产环境",
    "dr": "灾备环境",
    "both": "生产+灾备",
}


def _validate_ip(ip: str) -> Optional[str]:
    ip = (ip or "").strip()
    if not IP_PATTERN.match(ip):
        return None
    return ip


def _ng_login(base_url: str, username: str, password: str) -> dict:
    login_url = base_url.rstrip("/") + "/v1.0/login/"
    headers = {"Content-Type": "application/json"}
    data = {"username": username, "password": password}
    resp = requests.post(login_url, data=json.dumps(data), headers=headers, verify=False, timeout=30)
    resp.raise_for_status()
    result = resp.json()
    token = result["result"]["token"]
    session = resp.headers.get("Set-Cookie", "").replace("HttpOnly", "")
    headers["Cookie"] = session + "token=" + token
    return headers


def _add_threat_disposal(base_url: str, headers: dict, ip: str) -> dict:
    rest_url = base_url.rstrip("/") + "/v1.0/rest/"
    payload = [
        {
            "head": {"function": "add_threat_disposal", "module": "threat_disposal"},
            "body": {
                "threat_disposal_cfg_ext": {
                    "is_later": "no",
                    "threat_disposal_cfg": [
                        {
                            "ipv4": "yes",
                            "sip": ip,
                            "sport": "",
                            "dip": "",
                            "dport": "",
                            "proto": "",
                            "domain": "",
                            "url": "",
                            "dispose_threat_type": "",
                            "dispose_threat_id": "",
                            "app_name": "",
                            "app_id": "",
                            "qq": "",
                            "timeout": "7776000",
                            "action": "block",
                            "source": "manual",
                            "datatype": "connection",
                        }
                    ],
                }
            },
        }
    ]
    resp = requests.post(
        rest_url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        verify=False,
        timeout=30,
    )
    result = resp.json()
    head = result.get("head") or {}
    error_string = str(head.get("error_string") or "").strip()
    error_code = head.get("error_code", head.get("errorCode", ""))
    if error_string == "执行成功":
        return {
            "success": True,
            "message": "人工处置添加成功",
            "detail": error_string,
            "api_error_string": error_string,
            "api_error_code": error_code,
        }
    reason = error_string or "设备未返回 error_string"
    return {
        "success": False,
        "message": reason,
        "detail": error_string,
        "api_error_string": error_string,
        "api_error_code": error_code,
        "api_head": head,
    }


def _block_on_env(env_key: str, ip: str) -> dict:
    cfg = get_firewall_config()
    env_cfg = cfg.get("environments", {}).get(env_key, {})
    base_url = env_cfg.get("url", "")
    username = cfg.get("username", "")
    password = cfg.get("password", "")

    if not base_url or not username or not password:
        return {
            "environment": env_key,
            "environment_label": ENV_LABELS.get(env_key, env_key),
            "success": False,
            "message": "防火墙配置不完整",
        }

    try:
        headers = _ng_login(base_url, username, password)
        result = _add_threat_disposal(base_url, headers, ip)
        result["environment"] = env_key
        result["environment_label"] = ENV_LABELS.get(env_key, env_key)
        result["ip"] = ip
        return result
    except Exception as e:
        return {
            "environment": env_key,
            "environment_label": ENV_LABELS.get(env_key, env_key),
            "ip": ip,
            "success": False,
            "message": str(e),
            "detail": str(e),
            "api_error_string": str(e),
            "api_error_code": "exception",
        }


def block_ip(ip: str, environment: str = "prod", confirmed: bool = False) -> dict:
    """
    在防火墙上封禁单个 IP。
    environment: prod=生产, dr=灾备, both=双环境
    confirmed 必须为 True 才会执行（需用户明确确认）
    """
    valid_ip = _validate_ip(ip)
    if not valid_ip:
        return {"error": f"无效的 IP 地址: {ip}"}

    env = environment.lower().strip()
    if env not in ("prod", "dr", "both"):
        return {"error": "environment 必须是 prod、dr 或 both"}

    if not confirmed:
        return {
            "status": "pending_confirmation",
            "ip": valid_ip,
            "environment": env,
            "environment_label": ENV_LABELS.get(env, env),
            "message": "封禁操作需要用户明确确认。请让用户回复「确认封禁」后再调用，并设置 confirmed=true",
            "timeout_days": 90,
        }

    operator = get_operator()
    audit_cfg = get_audit_config()
    if audit_cfg.get("require_operator_for_block", True) and not operator:
        return {
            "error": "未登记操作人，请先在页面左下角填写姓名或工号后再执行封禁",
            "status": "operator_required",
            "ip": valid_ip,
        }

    targets = ["prod", "dr"] if env == "both" else [env]
    results = [_block_on_env(target, valid_ip) for target in targets]
    all_success = all(r.get("success") for r in results)

    record_block(
        operator=operator or "未知",
        target_ip=valid_ip,
        environment=env,
        success=all_success,
        action="block_ip",
        client_ip=get_client_ip(),
        detail={"results": results},
    )

    return {
        "ip": valid_ip,
        "environment": env,
        "environment_label": ENV_LABELS.get(env, env),
        "confirmed": True,
        "operator": operator,
        "success": all_success,
        "results": results,
        "message": "封禁完成" if all_success else _summarize_block_failures(results),
    }


def _summarize_block_failures(results: List[dict]) -> str:
    parts = []
    for item in results:
        if item.get("success"):
            continue
        label = item.get("environment_label") or item.get("environment", "")
        reason = item.get("api_error_string") or item.get("message") or item.get("detail") or "未知"
        parts.append(f"{label}: {reason}")
    return "；".join(parts) if parts else "部分环境封禁失败"


def block_ips_batch(ips: List[str], environment: str = "prod", confirmed: bool = False) -> dict:
    """批量封禁多个 IP。"""
    if not ips:
        return {"error": "IP 列表不能为空"}

    valid_ips = []
    invalid_ips = []
    for ip in ips:
        v = _validate_ip(ip)
        if v:
            valid_ips.append(v)
        else:
            invalid_ips.append(ip)

    if not valid_ips:
        return {"error": "没有有效的 IP 地址", "invalid_ips": invalid_ips}

    if not confirmed:
        return {
            "status": "pending_confirmation",
            "ips": valid_ips,
            "invalid_ips": invalid_ips,
            "environment": environment,
            "message": f"即将封禁 {len(valid_ips)} 个 IP，需要用户明确确认后再执行（confirmed=true）",
        }

    operator = get_operator()
    audit_cfg = get_audit_config()
    if audit_cfg.get("require_operator_for_block", True) and not operator:
        return {
            "error": "未登记操作人，请先在页面左下角填写姓名或工号后再执行封禁",
            "status": "operator_required",
            "ips": valid_ips,
        }

    results = []
    for ip in valid_ips:
        results.append(block_ip(ip=ip, environment=environment, confirmed=True))

    success_count = sum(1 for r in results if r.get("success"))
    return {
        "total": len(valid_ips),
        "success_count": success_count,
        "operator": operator,
        "invalid_ips": invalid_ips,
        "results": results,
        "message": f"批量封禁完成：{success_count}/{len(valid_ips)} 成功，操作人：{operator}",
    }
