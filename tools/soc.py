import datetime
import json
import time
from typing import Dict, List, Optional, Set

import requests

from app.config import get_soc_config

requests.packages.urllib3.disable_warnings()

SUCCESS_MARKERS = ("成功", "失陷")
ATTEMPT_MARKERS = ("企图", "(2)")
FAILED_MARKERS = ("失败", "(3)")
ATTACK_INDEXES = (
    "flow_td_ioc,flow_td_virus,flow_td_attack,flow_td_webattack,flow_td_webshell,idps,web_attack"
)

# NGSOC 告警列表 attackResult 枚举：1=成功 2=企图 3=失败（与平台界面一致）
ALARM_ATTACK_SUCCESS = 1
ALARM_ATTACK_ATTEMPT = 2
ALARM_ATTACK_FAILED = 3


def _soc_request(method: str, api_url: str, data: Optional[dict] = None) -> str:
    cfg = get_soc_config()
    token = cfg.get("token", "")
    headers = {"Content-Type": "application/json"}
    params = {"token": token}
    if method == "GET":
        resp = requests.get(api_url, headers=headers, params=params, verify=False, timeout=30)
    else:
        resp = requests.post(
            api_url,
            headers=headers,
            params=params,
            verify=False,
            data=json.dumps(data or {}),
            timeout=30,
        )
    return resp.text


def _since_ms(days: float = 1) -> int:
    ago = datetime.datetime.now() - datetime.timedelta(days=days)
    return int(time.mktime(ago.timetuple())) * 1000


def _hours_ago_ms(hours: float) -> int:
    ago = datetime.datetime.now() - datetime.timedelta(hours=hours)
    return int(time.mktime(ago.timetuple())) * 1000


def _truncate(text: object, max_len: int = 800) -> str:
    s = str(text or "").strip()
    if not s:
        return "无"
    return s if len(s) <= max_len else s[:max_len] + "..."


def _is_attack_success(result_code: object) -> bool:
    text = str(result_code or "")
    return any(marker in text for marker in SUCCESS_MARKERS)


def _classify_result(result_code: object) -> str:
    text = str(result_code or "")
    if _is_attack_success(text):
        return "success"
    if any(marker in text for marker in ATTEMPT_MARKERS):
        return "attempt"
    if any(marker in text for marker in FAILED_MARKERS):
        return "failed"
    return "unknown"


def _parse_soc_response(raw: str) -> dict:
    result = json.loads(raw)
    err_code = result.get("errCode")
    if err_code not in (0, None, "0"):
        raise RuntimeError(result.get("errMsg") or result.get("errDetail") or "SOC API 返回错误")
    data = result.get("data")
    if not isinstance(data, dict):
        raise RuntimeError(str(data or "SOC API 无有效 data 字段"))
    return result


def _build_attack_packet(src: dict) -> str:
    parts = []
    if src.get("uri"):
        parts.append("URI: " + str(src["uri"]))
    if src.get("http_parameter"):
        parts.append("参数: " + str(src["http_parameter"]))
    if src.get("http_req_header"):
        parts.append("请求头: " + _truncate(src["http_req_header"], 400))
    if src.get("vuln_desc"):
        parts.append("漏洞描述: " + str(src["vuln_desc"]))
    return "\n".join(parts) if parts else "无"


def _parse_hit(hit: dict) -> dict:
    src = hit.get("_source", {})
    return {
        "sip": src.get("sip", ""),
        "dip": src.get("dip", ""),
        "rule_name": src.get("rule_name", ""),
        "attack_result": src.get("result_code", ""),
        "result_category": _classify_result(src.get("result_code", "")),
        "occur_time": src.get("occur_time", ""),
        "uri": src.get("uri", ""),
        "http_parameter": src.get("http_parameter", ""),
        "http_req_header": src.get("http_req_header", ""),
        "http_rsp_body": src.get("http_rsp_body", ""),
        "vuln_desc": src.get("vuln_desc", ""),
        "severity": src.get("severity", ""),
        "domain": src.get("domain", ""),
        "country": src.get("geo_sip.country_name", "") if isinstance(src, dict) else "",
    }


def _format_soc_log(log: dict) -> dict:
    return {
        "攻击IP": log.get("sip", ""),
        "受害IP": log.get("dip", ""),
        "源IP": log.get("sip", ""),
        "目的IP": log.get("dip", ""),
        "攻击类型": log.get("rule_name", ""),
        "攻击结果": log.get("attack_result", ""),
        "结果分类": log.get("result_category", ""),
        "时间": log.get("occur_time", ""),
        "域名": log.get("domain", ""),
        "URI": log.get("uri", ""),
        "攻击数据包": _build_attack_packet(log),
        "响应数据包": _truncate(log.get("http_rsp_body"), 800),
    }


def _dedupe_logs(logs: List[dict]) -> List[dict]:
    seen = set()
    deduped = []
    for log in sorted(logs, key=lambda item: item.get("occur_time", ""), reverse=True):
        key = (log.get("rule_name"), log.get("sip"), log.get("dip"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(log)
    return deduped


def _filter_logs(
    logs: List[dict],
    sip: str,
    result_filter: str = "all",
    dip: str = "",
) -> List[dict]:
    filtered = []
    for log in logs:
        if sip and log.get("sip") != sip:
            continue
        if dip and log.get("dip") != dip:
            continue
        category = log.get("result_category") or _classify_result(log.get("attack_result"))
        if result_filter == "success" and category != "success":
            continue
        if result_filter == "attempt" and category != "attempt":
            continue
        if result_filter == "failed" and category != "failed":
            continue
        filtered.append(log)
    return filtered


def _summarize_log_stats(logs: List[dict]) -> dict:
    stats = {"success": 0, "attempt": 0, "failed": 0, "unknown": 0}
    for log in logs:
        category = log.get("result_category") or _classify_result(log.get("attack_result"))
        stats[category if category in stats else "unknown"] += 1
    stats["total"] = len(logs)
    return stats


def _fetch_soc_hits(
    st: int,
    te: int,
    keyword: str,
    lately_time: str = "1h",
    page_size: int = 100,
    max_pages: int = 20,
) -> List[dict]:
    cfg = get_soc_config()
    base_url = cfg.get("url", "https://soc.example.local")
    api_url = base_url + "/api/v1/searchs/search/getsearch"
    hits: List[dict] = []

    for page in range(1, max_pages + 1):
        data = {
            "stime": st,
            "etime": te,
            "latelyTime": lately_time,
            "keyword": keyword,
            "index": ATTACK_INDEXES,
            "interval": "5m",
            "page": page,
            "size": page_size,
            "lucene": False,
            "mode": "fastModel",
            "searchRange": "hotData",
            "domainInfoList": "",
        }
        raw = _soc_request("POST", api_url, data)
        result = _parse_soc_response(raw)
        page_hits = result.get("data", {}).get("search", {}).get("hits", [])
        if not page_hits:
            break
        hits.extend(page_hits)
        total = result.get("data", {}).get("total", 0)
        if page * page_size >= total or len(page_hits) < page_size:
            break
    return hits


def _summarize_ip_intel(ip: str) -> str:
    from app.tools import threatbook

    rep = threatbook.query_ip_reputation(ip)
    if rep.get("error"):
        return rep["error"]
    malicious = rep.get("是否恶意", "否")
    prefix = "[恶意] " if rep.get("is_malicious") else ""
    return (
        f"{prefix}是否恶意:{malicious}; "
        f"归属地:{rep.get('归属地', '未知')}; "
        f"信誉等级:{rep.get('信誉等级', '未知')}"
    )


def _analyze_false_positive(log: dict) -> dict:
    """基于请求/响应包特征做误报初判（供 AI 复核与回复引用）。"""
    rule_name = str(log.get("rule_name", ""))
    rule_lower = rule_name.lower()
    uri = str(log.get("uri", "")).lower()
    param = str(log.get("http_parameter", "")).lower()
    req_header = str(log.get("http_req_header", "")).lower()
    rsp = str(log.get("http_rsp_body", "") or "")
    rsp_lower = rsp.lower()
    attack_result = str(log.get("attack_result", ""))
    combined_req = f"{uri} {param} {req_header}"

    def _result(verdict: str, confidence: str, reason: str, is_fp: Optional[bool]):
        return {
            "误报研判": verdict,
            "置信度": confidence,
            "误报分析依据": reason,
            "is_false_positive": is_fp,
        }

    # 挖矿类告警：平台告警列表中多为实锤
    if any(k in rule_name for k in ("挖矿", "Stratum", "XMRig", "Ethstratum", "矿池")):
        return _result(
            "实锤攻击",
            "高",
            "告警类型为挖矿协议/木马通信，属于明确恶意行为",
            False,
        )

    # UEditor 等配置接口：响应为正常 JSON 配置，多为探测/信息泄露误报
    if "空口令" in rule_name or "empty password" in rule_lower or "empty_password" in rule_lower:
        if uri.startswith("/api/") or "/api/" in uri:
            biz_markers = ("recordid", "attendance", "numericalorder", "enterpriseid", "menuid")
            if any(m in combined_req for m in biz_markers):
                return _result(
                    "疑似误报",
                    "高",
                    "告警归类为 Web 空口令登录，但请求 URI/参数为业务 API（如考勤、订单接口），"
                    "未见登录表单或空账号密码字段，极可能为规则误报",
                    True,
                )
        if not any(k in combined_req for k in ("password", "passwd", "pwd", "username", "user=", "pass=")):
            if rsp.strip() and rsp.strip() not in ("无", "-", "null"):
                if any(k in rsp for k in ('"code"', '"data"', '"success"', '"result"')):
                    return _result(
                        "疑似误报",
                        "中",
                        "未见登录凭据字段，响应为正常 JSON 业务数据，与空口令登录特征不符",
                        True,
                    )

    if "ueditor" in combined_req or "ueditor" in rule_lower:
        if "action=config" in combined_req or "config" in param:
            if any(k in rsp for k in ("videoMaxSize", "fileActionName", "imageActionName", "fileManager")):
                return _result(
                    "疑似误报",
                    "高",
                    "UEditor config 接口返回正常组件配置 JSON，未见 exploit payload 或 webshell 回显，"
                    "多为扫描/信息泄露规则命中",
                    True,
                )
        if "upload" in combined_req and any(k in rsp_lower for k in ("state", "success", "url")):
            if "<?php" not in rsp_lower and "eval(" not in rsp_lower:
                return _result(
                    "待核实",
                    "中",
                    "存在 UEditor 上传相关请求，响应含 upload 成功字段，需核对是否实际上传 webshell",
                    None,
                )

    # 响应体含明确入侵/webshell 特征 → 实锤
    shell_markers = ("<?php", "eval(", "base64_decode", "cmd.exe", "/bin/sh", "whoami", "passwd")
    if any(m in rsp_lower for m in shell_markers):
        return _result(
            "实锤攻击",
            "高",
            f"响应体含可疑执行/webshell 特征（如 {next(m for m in shell_markers if m in rsp_lower)}）",
            False,
        )

    # SQL 注入成功回显
    if any(k in rsp_lower for k in ("syntax error", "mysql", "ora-", "sqlstate", "odbc")):
        if any(k in combined_req for k in ("'", "union", "select", "or 1=1", "sleep(")):
            return _result(
                "实锤攻击",
                "高",
                "请求含 SQL 注入 payload 且响应含数据库错误/回显特征",
                False,
            )

    # 扫描/探测类
    if any(k in rule_lower for k in ("扫描", "scan", "探测", "probe", "爬虫")):
        return _result(
            "疑似误报",
            "中",
            "规则归类为扫描/探测，通常无实质入侵成功证据",
            True,
        )

    # 标记成功但无响应体
    if any(k in attack_result for k in SUCCESS_MARKERS):
        if not rsp.strip() or rsp.strip() in ("无", "-", "null"):
            return _result(
                "待核实",
                "中",
                "告警标记为攻击成功/失陷，但响应体为空，需结合请求 payload 与业务日志人工复核",
                None,
            )
        # 404/403 静态页
        if any(k in rsp_lower for k in ("404 not found", "403 forbidden", "page not found")):
            return _result(
                "疑似误报",
                "中",
                "响应为 404/403 等拒绝或不存在页面，攻击可能未真正成功",
                True,
            )

    # 仅访问首页/静态资源
    if uri in ("/", "/index.html", "/favicon.ico") or uri.endswith((".css", ".js", ".png", ".jpg")):
        return _result(
            "疑似误报",
            "中",
            "请求目标为静态资源或首页，缺乏攻击 payload",
            True,
        )

    return _result(
        "待核实",
        "低",
        "请求/响应特征不足以自动定性，请结合攻击类型与业务场景人工判断",
        None,
    )


def _compose_fp_ai_text(log: dict, fp: dict) -> str:
    """生成可读的 AI 误报分析摘要（基于真实请求/响应内容）。"""
    req_preview = _truncate(_build_attack_packet(log), 150)
    rsp_preview = _truncate(log.get("http_rsp_body"), 150)
    return (
        f"【误报分析】{fp['误报研判']}（置信度{fp['置信度']}）。"
        f"请求摘要：{req_preview}；响应摘要：{rsp_preview}。"
        f"依据：{fp['误报分析依据']}"
    )


def _enrich_soc_record(log: dict, include_intel: bool = False, ip_intel: str = "") -> dict:
    fp = _analyze_false_positive(log)
    record = _format_soc_log(log)
    record.update(fp)
    record["AI误报分析"] = _compose_fp_ai_text(log, fp)
    if include_intel:
        record["IP情报"] = ip_intel
        record["AI研判结果"] = _ai_assess(log, ip_intel, fp)
    return record


def _ai_assess(entry: dict, ip_intel: str, fp: Optional[dict] = None) -> str:
    fp = fp or _analyze_false_positive(entry)
    verdict = fp.get("误报研判", "待核实")
    result = str(entry.get("attack_result", ""))
    severity = str(entry.get("severity", ""))

    if verdict == "疑似误报":
        return f"低优先级：{fp.get('误报分析依据', '')}；建议持续观察，暂不建议直接封禁"
    if verdict == "实锤攻击":
        return "极高危：请求/响应显示攻击很可能已成功，建议立即封禁攻击 IP、排查受害资产并留存证据"

    intel_lower = ip_intel.lower()
    if "恶意" in intel_lower and verdict != "疑似误报":
        return "高危：攻击源命中威胁情报且攻击证据充分，建议封禁并溯源"
    if "失陷" in result:
        return "极高危：目标可能已失陷，建议隔离受害主机并应急响应"
    if "成功" in result:
        return "高危：攻击已成功（误报研判：待核实），建议封禁攻击 IP 并排查受害资产"
    if severity and any(x in severity for x in ("高", "critical", "Critical")):
        return "中高危：告警级别较高，建议优先处置"
    return "中危：建议结合误报分析与业务确认影响"


def _ms_to_time_str(ms: object) -> str:
    try:
        ts = int(ms) / 1000.0
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError):
        return str(ms or "")


def _join_ips(value: object) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value if v)
    return str(value or "")


def _alarm_attack_result_label(code: object) -> str:
    mapping = {1: "成功", 2: "企图", 3: "失败"}
    try:
        return mapping.get(int(code), f"未知({code})")
    except (TypeError, ValueError):
        return str(code or "未知")


def _alarms_list_request(body: dict) -> dict:
    cfg = get_soc_config()
    api_url = cfg.get("url", "https://soc.example.local") + "/api/v1/alarms/list"
    raw = _soc_request("POST", api_url, body)
    return _parse_soc_response(raw)


def _alarm_matches_dev_ip(alarm: dict, dev_ip: str) -> bool:
    if not dev_ip:
        return True
    haystacks: List[str] = []
    for key in ("attackerIp", "victimIp", "srcIp", "dstIp", "attackerContent", "victimContent"):
        val = alarm.get(key)
        if isinstance(val, list):
            haystacks.extend(str(v) for v in val)
        elif val:
            haystacks.append(str(val))
    for asset in alarm.get("relevantAssetsName") or []:
        if isinstance(asset, dict):
            for ip in asset.get("ip") or []:
                haystacks.append(str(ip))
    return dev_ip in haystacks


def _format_alarm_record(alarm: dict, include_intel: bool = False, ip_intel: str = "") -> dict:
    src_ip = _join_ips(alarm.get("srcIp"))
    dst_ip = _join_ips(alarm.get("dstIp"))
    # 攻击者/受害者是角色字段，可能与通信两端不同；缺失时回退到 sip/dip
    attacker = _join_ips(alarm.get("attackerIp") or alarm.get("attackerContent")) or src_ip
    victim = _join_ips(alarm.get("victimIp") or alarm.get("victimContent")) or dst_ip
    rule_name = str(alarm.get("name") or alarm.get("ruleCategoryName") or "")
    record = {
        "源IP": src_ip,
        "目的IP": dst_ip,
        "sip": src_ip,
        "dip": dst_ip,
        "攻击IP": attacker,
        "受害IP": victim,
        "攻击类型": rule_name,
        "威胁类型": alarm.get("ruleCategoryName", ""),
        "攻击结果": _alarm_attack_result_label(alarm.get("attackResult")),
        "失陷状态": "已失陷" if alarm.get("compromiseState") else "未失陷",
        "时间": _ms_to_time_str(alarm.get("timestamp") or alarm.get("logEndTime")),
        "出现次数": alarm.get("times", 1),
        "攻击数据包": "（告警列表为聚合视图，不含请求包；如需包级分析请查原始流量日志）",
        "响应数据包": "（告警列表为聚合视图，不含响应包）",
        "数据来源": "NGSOC 告警列表 /api/v1/alarms/list",
    }
    fp = _analyze_false_positive({"rule_name": rule_name, "uri": "", "http_parameter": "", "http_rsp_body": ""})
    record.update(fp)
    record["AI误报分析"] = (
        f"【告警级研判】{fp['误报研判']}（置信度{fp['置信度']}）。"
        f"依据：{fp['误报分析依据']}。"
        f"本条来自平台告警聚合（出现 {record['出现次数']} 次），非单条原始流量。"
    )
    if include_intel and attacker:
        record["IP情报"] = ip_intel
        record["AI研判结果"] = _ai_assess(
            {"rule_name": rule_name, "attack_result": record["攻击结果"], "severity": alarm.get("severity", "")},
            ip_intel,
            fp,
        )
    return record


def _fetch_success_alarms(
    hours: float,
    dev_ip: str = "",
    limit: int = 50,
    max_pages: int = 30,
) -> List[dict]:
    st = _hours_ago_ms(hours)
    te = int(round(time.time() * 1000))
    matched: List[dict] = []
    page_size = min(100, max(limit, 20))

    for page in range(1, max_pages + 1):
        body = {
            "page": page,
            "size": page_size,
            "latestTimestamp": [st, te],
        }
        result = _alarms_list_request(body)
        items = result.get("data", {}).get("data") or []
        if not items:
            break
        for alarm in items:
            if alarm.get("attackResult") != ALARM_ATTACK_SUCCESS:
                continue
            ts = int(alarm.get("timestamp") or alarm.get("logEndTime") or 0)
            if ts and ts < st:
                continue
            if not _alarm_matches_dev_ip(alarm, dev_ip.strip()):
                continue
            matched.append(alarm)
            if len(matched) >= limit:
                return matched
        total = result.get("data", {}).get("total", 0)
        if page * page_size >= total:
            break
    return matched


def soc_success_attacks(hours: float = 1, dev_ip: str = "", limit: int = 50) -> dict:
    """
    检索最近 N 小时 NGSOC 平台「告警列表」中攻击成功的告警（与界面一致）。

    使用 POST /api/v1/alarms/list，筛选 attackResult=1（成功）。
    原始探针流量请用 soc_flow_success_attacks（getsearch）。
    """
    try:
        alarms = _fetch_success_alarms(hours=hours, dev_ip=dev_ip, limit=limit)
    except Exception as e:
        return {"error": str(e), "hours": hours, "source": "alarms_list"}

    if not alarms:
        return {
            "hours": hours,
            "dev_ip": dev_ip or "全部",
            "total_success": 0,
            "records": [],
            "source": "alarms_list",
            "api": "/api/v1/alarms/list",
            "message": f"最近 {hours} 小时告警列表中未发现攻击成功记录",
        }

    unique_sips: Set[str] = set()
    for alarm in alarms:
        for ip_field in ("attackerIp", "srcIp"):
            for ip in alarm.get(ip_field) or []:
                if ip:
                    unique_sips.add(str(ip))

    ip_intel_cache: Dict[str, str] = {}
    for sip in list(unique_sips)[:15]:
        try:
            ip_intel_cache[sip] = _summarize_ip_intel(sip)
        except Exception as e:
            ip_intel_cache[sip] = f"查询失败: {e}"

    records = []
    for alarm in alarms:
        sip = ""
        for ip_field in ("attackerIp", "srcIp"):
            ips = alarm.get(ip_field) or []
            if ips:
                sip = str(ips[0])
                break
        ip_intel = ip_intel_cache.get(sip, "未查询")
        records.append(_format_alarm_record(alarm, include_intel=True, ip_intel=ip_intel))

    fp_stats = {"疑似误报": 0, "实锤攻击": 0, "待核实": 0}
    for rec in records:
        v = rec.get("误报研判", "待核实")
        fp_stats[v] = fp_stats.get(v, 0) + 1

    return {
        "hours": hours,
        "dev_ip": dev_ip or "全部",
        "total_success": len(records),
        "false_positive_stats": fp_stats,
        "records": records,
        "source": "alarms_list",
        "api": "/api/v1/alarms/list",
        "message": (
            f"最近 {hours} 小时告警列表共 {len(records)} 条攻击成功告警"
            f"（疑似误报 {fp_stats['疑似误报']} / 实锤 {fp_stats['实锤攻击']} / 待核实 {fp_stats['待核实']}）"
        ),
        "note": "数据来源为 NGSOC 告警列表（与平台界面一致），非探针原始流量 getsearch。",
    }


def soc_flow_success_attacks(hours: float = 1, dev_ip: str = "", limit: int = 50) -> dict:
    """
    检索最近 N 小时 SOC 攻击成功日志，输出攻击/受害 IP、类型、请求响应包、时间、IP 情报及 AI 研判。
    """
    st = _hours_ago_ms(hours)
    te = int(round(time.time() * 1000))
    keyword = f'dev_ip = ("{dev_ip.strip()}")' if dev_ip and dev_ip.strip() else ""

    try:
        hits = _fetch_soc_hits(st, te, keyword, lately_time="1h" if hours <= 1 else "24h")
    except Exception as e:
        return {"error": str(e), "hours": hours}

    success_logs = []
    for hit in hits:
        parsed = _parse_hit(hit)
        if not _is_attack_success(parsed.get("attack_result")):
            continue
        success_logs.append(parsed)

    success_logs = success_logs[:limit]
    if not success_logs:
        return {
            "hours": hours,
            "dev_ip": dev_ip or "全部探针",
            "total_success": 0,
            "records": [],
            "message": f"最近 {hours} 小时未发现攻击成功日志",
        }

    unique_sips: Set[str] = set()
    for log in success_logs:
        sip = log.get("sip")
        if sip:
            unique_sips.add(sip)

    ip_intel_cache: Dict[str, str] = {}
    for sip in list(unique_sips)[:15]:
        try:
            ip_intel_cache[sip] = _summarize_ip_intel(sip)
        except Exception as e:
            ip_intel_cache[sip] = f"查询失败: {e}"

    records = []
    for log in success_logs:
        sip = log.get("sip", "")
        ip_intel = ip_intel_cache.get(sip, "未查询")
        records.append(_enrich_soc_record(log, include_intel=True, ip_intel=ip_intel))

    fp_stats = {"疑似误报": 0, "实锤攻击": 0, "待核实": 0}
    for rec in records:
        v = rec.get("误报研判", "待核实")
        fp_stats[v] = fp_stats.get(v, 0) + 1

    return {
        "hours": hours,
        "dev_ip": dev_ip or "全部探针",
        "total_success": len(records),
        "false_positive_stats": fp_stats,
        "records": records,
        "message": (
            f"最近 {hours} 小时共 {len(records)} 条攻击成功记录"
            f"（疑似误报 {fp_stats['疑似误报']} / 实锤 {fp_stats['实锤攻击']} / 待核实 {fp_stats['待核实']}）"
        ),
    }


def td_attack(dev_ip: str) -> dict:
    """获取指定探针 IP 过去 24 小时各索引攻击日志数量。"""
    cfg = get_soc_config()
    base_url = cfg.get("url", "https://soc.example.local")
    api_url = base_url + "/api/v1/searchs/search/getsearch"
    st = _since_ms(1)
    te = int(round(time.time() * 1000))
    indexes = [
        "flow_td_webattack",
        "flow_td_attack",
        "flow_td_webshell",
        "flow_td_ioc",
        "web_attack",
        "idps",
    ]
    result = {}
    for index in indexes:
        data = {
            "stime": st,
            "etime": te,
            "latelyTime": "24h",
            "keyword": f'dev_ip = ("{dev_ip}")',
            "index": index,
            "interval": "25m",
            "page": 1,
            "size": 100,
            "lucene": False,
            "mode": "fastModel",
            "searchRange": "hotData",
            "domainInfoList": "",
        }
        try:
            raw = _soc_request("POST", api_url, data)
            total = _parse_soc_response(raw)["data"]["total"]
            result[index] = total
        except Exception as e:
            result[index] = f"error: {e}"
    return {"dev_ip": dev_ip, "attack_counts": result}


def soc_threat(
    sip: str,
    days: float = 7,
    result_filter: str = "success",
    dip: str = "",
    dedupe: bool = True,
    limit: int = 30,
) -> dict:
    """
    查询指定源 IP 在 SOC 流量日志中的攻击记录。

    result_filter: all=全部 | success=仅成功/失陷 | attempt=企图 | failed=失败
    默认 success，与 SOC 告警视图一致；全部流量含大量扫描失败记录，需显式传 all。
    """
    sip = sip.strip()
    if not sip:
        return {"error": "sip 不能为空"}

    st = _since_ms(days)
    te = int(round(time.time() * 1000))
    lately = "7d" if days >= 7 else ("24h" if days <= 1 else "7d")
    keyword = f'sip = ("{sip}")'

    try:
        hits = _fetch_soc_hits(
            st,
            te,
            keyword,
            lately_time=lately,
            page_size=100,
            max_pages=10,
        )
    except Exception as e:
        return {"error": str(e), "sip": sip}

    parsed_logs = [_parse_hit(hit) for hit in hits]
    stats = _summarize_log_stats(parsed_logs)
    filtered = _filter_logs(parsed_logs, sip=sip, result_filter=result_filter, dip=dip.strip())
    if dedupe:
        filtered = _dedupe_logs(filtered)

    filtered.sort(key=lambda item: item.get("occur_time", ""), reverse=True)
    limited = filtered[:limit]
    records = [_enrich_soc_record(log) for log in limited]

    fp_stats = {"疑似误报": 0, "实锤攻击": 0, "待核实": 0}
    for rec in records:
        v = rec.get("误报研判", "待核实")
        fp_stats[v] = fp_stats.get(v, 0) + 1

    filter_label = {
        "all": "全部流量日志",
        "success": "攻击成功/失陷",
        "attempt": "攻击企图",
        "failed": "攻击失败",
    }.get(result_filter, result_filter)

    return {
        "sip": sip,
        "days": days,
        "result_filter": result_filter,
        "dip_filter": dip or "不限",
        "stats": stats,
        "matched_total": len(filtered),
        "returned": len(records),
        "false_positive_stats": fp_stats,
        "records": records,
        "summary": (
            f"近 {days} 天源 IP {sip} 共 {stats['total']} 条流量日志"
            f"（成功 {stats['success']} / 企图 {stats['attempt']} / 失败 {stats['failed']}）。"
            f"当前筛选「{filter_label}」匹配 {len(filtered)} 条"
            f"{f'，已去重' if dedupe else ''}，返回 {len(records)} 条。"
            f"误报初判：疑似误报 {fp_stats['疑似误报']} / 实锤 {fp_stats['实锤攻击']} / 待核实 {fp_stats['待核实']}。"
        ),
        "note": (
            "SOC getsearch 返回的是探针流量日志，含大量扫描失败记录；"
            "与界面「告警」视图数量可能不同，查攻击成功请使用 result_filter=success。"
        ),
    }
