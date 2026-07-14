import json
from typing import Any, Callable, Dict, List, Union

from app.tools import firewall, soc, threatbook, zabbix

ToolFn = Callable[..., dict]

TOOL_REGISTRY: Dict[str, ToolFn] = {
    "td_attack": soc.td_attack,
    "soc_threat": soc.soc_threat,
    "query_ip_reputation": threatbook.query_ip_reputation,
    "query_ip_details": threatbook.query_ip_details,
    "get_zabbix_data": zabbix.get_zabbix_data,
    "get_zabbix_max_data": zabbix.get_zabbix_max_data,
    "block_ip": firewall.block_ip,
    "block_ips_batch": firewall.block_ips_batch,
}

TOOL_SCHEMAS: List[dict] = [
    {
        "type": "function",
        "function": {
            "name": "td_attack",
            "description": "查询指定探针/设备 IP 过去 24 小时在各攻击索引中的日志数量统计",
            "parameters": {
                "type": "object",
                "properties": {
                    "dev_ip": {"type": "string", "description": "探针或设备 IP 地址"},
                },
                "required": ["dev_ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "soc_threat",
            "description": "查询指定源 IP 在 SOC 平台中的威胁攻击日志详情（近 7 天）",
            "parameters": {
                "type": "object",
                "properties": {
                    "sip": {"type": "string", "description": "攻击源 IP 地址"},
                },
                "required": ["sip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_ip_reputation",
            "description": "查询 IP 威胁信誉情报，判断是否为恶意 IP（微步 ThreatBook）",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_address": {"type": "string", "description": "待查询 IP 地址"},
                },
                "required": ["ip_address"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_ip_details",
            "description": "查询 IP 的详细威胁情报信息，包括地理位置、关联样本等",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_address": {"type": "string", "description": "待查询 IP 地址"},
                },
                "required": ["ip_address"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_zabbix_data",
            "description": "根据主机 IP 获取 Zabbix 最新监控数据（CPU、内存、流量等）",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_address": {"type": "string", "description": "主机 IP 地址"},
                },
                "required": ["ip_address"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_zabbix_max_data",
            "description": "根据主机 IP 获取 Zabbix 过去 24 小时监控峰值数据",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_address": {"type": "string", "description": "主机 IP 地址"},
                },
                "required": ["ip_address"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "block_ip",
            "description": "在 NG 防火墙上封禁攻击源 IP（默认封禁 90 天）。environment: prod=生产环境, dr=灾备环境, both=双环境。只有用户明确说「确认封禁」时才设 confirmed=true",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "要封禁的 IP 地址"},
                    "environment": {
                        "type": "string",
                        "enum": ["prod", "dr", "both"],
                        "description": "封禁环境：prod 生产 / dr 灾备 / both 双环境",
                    },
                    "confirmed": {
                        "type": "boolean",
                        "description": "用户是否已明确确认封禁，未确认时必须为 false",
                    },
                },
                "required": ["ip", "confirmed"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "block_ips_batch",
            "description": "批量封禁多个 IP。只有用户明确确认后才设 confirmed=true",
            "parameters": {
                "type": "object",
                "properties": {
                    "ips": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "要封禁的 IP 列表",
                    },
                    "environment": {
                        "type": "string",
                        "enum": ["prod", "dr", "both"],
                        "description": "封禁环境",
                    },
                    "confirmed": {
                        "type": "boolean",
                        "description": "用户是否已明确确认",
                    },
                },
                "required": ["ips", "confirmed"],
            },
        },
    },
]


def execute_tool(name: str, arguments: Union[str, dict]) -> Any:
    fn = TOOL_REGISTRY.get(name)
    if not fn:
        return {"error": f"未知工具: {name}"}

    if isinstance(arguments, str):
        try:
            args = json.loads(arguments) if arguments else {}
        except json.JSONDecodeError:
            return {"error": f"工具参数 JSON 解析失败: {arguments}"}
    else:
        args = arguments

    try:
        return fn(**args)
    except TypeError as e:
        return {"error": f"工具参数错误: {e}"}
    except Exception as e:
        return {"error": str(e)}
