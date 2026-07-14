"""将现有安全工具封装为 LangChain StructuredTool（描述保持简短，避免被模型复述泄露）。"""
from typing import List

from langchain_core.tools import StructuredTool

from app.tools import firewall, soc, zabbix, edr


def get_langchain_tools() -> List[StructuredTool]:
    """威胁情报不在此列表：由后端直连微步 API，LLM 不可调用也不可编造。"""
    return [
        StructuredTool.from_function(
            func=soc.td_attack,
            name="td_attack",
            description="查询探针 IP 过去 24 小时攻击索引日志统计",
        ),
        StructuredTool.from_function(
            func=soc.soc_threat,
            name="soc_threat",
            description="按源 IP 查询 SOC 攻击日志，可设 days、result_filter、dip",
        ),
        StructuredTool.from_function(
            func=soc.soc_success_attacks,
            name="soc_success_attacks",
            description="查询最近 N 小时 SOC 攻击成功记录，hours 默认 1",
        ),
        StructuredTool.from_function(
            func=edr.edr_alerts,
            name="edr_alerts",
            description="查询 EDR 云眼最近 N 小时反弹Shell/WebShell 告警，hours 默认 1",
        ),
        StructuredTool.from_function(
            func=zabbix.get_zabbix_cpu_memory,
            name="get_zabbix_cpu_memory",
            description="查询主机 CPU/内存当前值与时段均值及告警",
        ),
        StructuredTool.from_function(
            func=zabbix.get_zabbix_data,
            name="get_zabbix_data",
            description="获取主机 Zabbix 最新监控项",
        ),
        StructuredTool.from_function(
            func=zabbix.get_zabbix_max_data,
            name="get_zabbix_max_data",
            description="获取主机 Zabbix 24 小时峰值与均值",
        ),
        StructuredTool.from_function(
            func=firewall.block_ip,
            name="block_ip",
            description="封禁单个 IP，须用户确认后执行",
        ),
        StructuredTool.from_function(
            func=firewall.block_ips_batch,
            name="block_ips_batch",
            description="批量封禁 IP，须用户确认后执行",
        ),
    ]
