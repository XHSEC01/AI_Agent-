"""IP 封禁：仅来自防火墙 API 真实调用结果，禁止 LLM 编造成功/失败原因。"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from app.request_context import get_operator
from app.threat_intel_service import extract_ips
from app.tools import firewall

_CONFIRM_KEYWORDS = ("确认封禁", "执行封禁", "确认执行封禁", "立即封禁", "马上封禁")

_PREVIEW_KEYWORDS = ("封禁", "block", "拉黑", "处置")

_FAKE_BLOCK_PATTERNS = (
    re.compile(r"封禁.{0,20}(已|成功|完成|执行成功|失败)", re.I),
    re.compile(r"(已|成功|失败).{0,10}封禁", re.I),
    re.compile(r"block.{0,10}(success|fail)", re.I),
)


def parse_environment(text: str) -> str:
    has_prod = any(k in text for k in ("生产", "prod"))
    has_dr = any(k in text for k in ("灾备", "dr"))
    if has_prod and has_dr:
        return "both"
    if has_dr:
        return "dr"
    return "prod"


def is_confirmed_block_request(text: str) -> bool:
    if not extract_ips(text):
        return False
    return any(k in (text or "") for k in _CONFIRM_KEYWORDS)


def is_block_related(text: str) -> bool:
    if not extract_ips(text):
        return False
    lower = (text or "").lower()
    return any(k in lower for k in _PREVIEW_KEYWORDS) or any(k in text for k in _CONFIRM_KEYWORDS)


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


def _env_failure_reason(item: dict) -> str:
    return (
        str(item.get("api_error_string") or "").strip()
        or str(item.get("detail") or "").strip()
        or str(item.get("message") or "").strip()
        or "设备未返回失败原因"
    )


def _build_block_meta(result: dict) -> dict:
    failure_reasons = []
    for item in result.get("results") or []:
        if item.get("success"):
            continue
        failure_reasons.append(
            {
                "environment": item.get("environment_label") or item.get("environment", ""),
                "reason": _env_failure_reason(item),
                "api_error_code": item.get("api_error_code"),
            }
        )
    meta = {
        "success": bool(result.get("success")),
        "ip": result.get("ip"),
        "environment": result.get("environment"),
        "operator": result.get("operator") or get_operator(),
        "source": "firewall_api",
    }
    if failure_reasons:
        meta["failure_reasons"] = failure_reasons
    if result.get("error"):
        meta["failure_reasons"] = [{"reason": result["error"], "environment": ""}]
    return meta


def _tool_step(ip: str, environment: str, confirmed: bool, result: dict) -> dict:
    return {
        "tool": "firewall_api",
        "arguments": {
            "ip": ip,
            "environment": environment,
            "confirmed": confirmed,
            "source": "ng_firewall_api",
        },
        "result_preview": json.dumps(result, ensure_ascii=False, default=str)[:500],
        "result": result,
    }


def format_block_reply(result: dict) -> str:
    """仅根据防火墙 API 返回字段生成回复，禁止模型改写。"""
    if result.get("error"):
        return f"【防火墙 API】封禁未执行\n失败原因：{result['error']}"

    if result.get("status") == "operator_required":
        reason = result.get("error") or "未登记操作人"
        return f"【防火墙 API】封禁未执行\n失败原因：{reason}"

    if result.get("status") == "pending_confirmation":
        env = result.get("environment_label") or result.get("environment", "prod")
        return (
            f"【待确认】将对 IP {result.get('ip')} 在 {env} 执行封禁（默认 90 天）。\n"
            f"请回复「确认封禁 {result.get('ip')}，生产环境」并确保已填写操作人。"
        )

    ip = result.get("ip", "")
    env_label = result.get("environment_label") or result.get("environment", "")
    operator = result.get("operator") or get_operator() or "未知"

    if result.get("success"):
        lines = [f"【防火墙 API 已执行】IP {ip} 在 {env_label} 封禁成功。"]
        for item in result.get("results") or []:
            label = item.get("environment_label") or item.get("environment", "")
            if item.get("success"):
                detail = item.get("api_error_string") or item.get("detail") or item.get("message") or "执行成功"
                lines.append(f"- {label}：成功（{detail}）")
            else:
                reason = _env_failure_reason(item)
                code = item.get("api_error_code")
                line = f"- {label}：失败\n  失败原因：{reason}"
                if code not in (None, ""):
                    line += f"\n  错误码：{code}"
                lines.append(line)
        lines.append(f"操作人：{operator}")
        return "\n".join(lines)

    lines = [f"【防火墙 API 已执行】IP {ip} 封禁失败"]
    summary = result.get("message")
    if summary and summary not in ("部分环境封禁失败",):
        lines.append(f"汇总：{summary}")
    for item in result.get("results") or []:
        label = item.get("environment_label") or item.get("environment", "")
        reason = _env_failure_reason(item)
        code = item.get("api_error_code")
        line = f"- {label}：失败\n  失败原因：{reason}"
        if code not in (None, ""):
            line += f"\n  错误码：{code}"
        lines.append(line)
    if not result.get("results"):
        lines.append(f"失败原因：{result.get('message') or result.get('error') or '未知'}")
    lines.append(f"操作人：{operator}")
    return "\n".join(lines)


def execute_confirmed_block(text: str) -> dict:
    ip = extract_ips(text)[0]
    environment = parse_environment(text)
    result = firewall.block_ip(ip=ip, environment=environment, confirmed=True)
    return {
        "reply": format_block_reply(result),
        "tool_steps": [_tool_step(ip, environment, True, result)],
        "block_result": _build_block_meta(result),
    }


def execute_block_preview(text: str) -> dict:
    ip = extract_ips(text)[0]
    environment = parse_environment(text)
    result = firewall.block_ip(ip=ip, environment=environment, confirmed=False)
    return {
        "reply": format_block_reply(result),
        "tool_steps": [_tool_step(ip, environment, False, result)],
        "block_result": {"success": False, "preview": True, "ip": ip, "source": "firewall_api"},
    }


def _block_tool_called(intermediate_steps: list) -> bool:
    for action, _ in intermediate_steps or []:
        if action.tool in ("block_ip", "block_ips_batch", "firewall_api"):
            return True
    return False


def _extract_block_result(intermediate_steps: list) -> Optional[dict]:
    for action, observation in reversed(intermediate_steps or []):
        if action.tool not in ("block_ip", "block_ips_batch"):
            continue
        parsed = _parse_observation(observation)
        if parsed and not parsed.get("error"):
            return parsed
    return None


def llm_claims_block_outcome(text: str) -> bool:
    if not text:
        return False
    return any(p.search(text) for p in _FAKE_BLOCK_PATTERNS)


def enforce_block_api(
    user_input: str,
    llm_reply: str,
    intermediate_steps: list,
) -> Tuple[str, Optional[dict], List[dict]]:
    if is_confirmed_block_request(user_input):
        payload = execute_confirmed_block(user_input)
        return payload["reply"], payload.get("block_result"), payload["tool_steps"]

    api_result = _extract_block_result(intermediate_steps)
    if api_result and api_result.get("confirmed"):
        ip = api_result.get("ip") or extract_ips(user_input)[0]
        env = api_result.get("environment") or parse_environment(user_input)
        return (
            format_block_reply(api_result),
            _build_block_meta(api_result),
            [_tool_step(ip, env, True, api_result)],
        )

    if llm_claims_block_outcome(llm_reply) and not _block_tool_called(intermediate_steps):
        if is_block_related(user_input):
            preview = execute_block_preview(user_input)
            return (
                "【系统提示】模型未调用防火墙 API，以下结果不可信。\n\n" + preview["reply"],
                preview.get("block_result"),
                preview["tool_steps"],
            )
        return (
            "【系统提示】未检测到防火墙 API 调用，封禁结果无效，请勿相信模型口头答复。",
            None,
            [],
        )

    if llm_claims_block_outcome(llm_reply) and _block_tool_called(intermediate_steps) and api_result:
        ip = api_result.get("ip") or extract_ips(user_input)[0]
        env = api_result.get("environment") or parse_environment(user_input)
        return (
            format_block_reply(api_result),
            _build_block_meta(api_result),
            [_tool_step(ip, env, bool(api_result.get("confirmed")), api_result)],
        )

    return llm_reply, None, []
