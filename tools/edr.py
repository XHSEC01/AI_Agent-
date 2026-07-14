"""信舱云主机安全 / 安全狗云眼（Deep Security）EDR 告警查询。

鉴权与请求签名逻辑对齐 sdog.py + 官方 API 手册。
现网可用路径（经实测）：
- 反弹 Shell：GET /sdapi/cloudeyes/invade/reboundshell/server-count/list（须 userName）
  + /sdapi/cloudeyes/invade/reboundshell/server/{macCode}/detail/list
- WebShell：GET /sdapi/cloudeyes/invade/webshell/server-count/list
  + /sdapi/cloudeyes/invade/webshell/server/{macCode}/detail/list
说明：部分 *-monitor/record/list 接口在现网返回参数错误，故改走 invade 明细。
"""
from __future__ import annotations

import datetime
import hmac
import json
import operator
import random
import time
from hashlib import sha256
from typing import Any, Dict, List, Optional, Sequence

import requests

from app.config import get_edr_config

requests.packages.urllib3.disable_warnings()


def _random_str(n: int = 10) -> str:
    chars = "0123456789abcdefghigklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(random.choice(chars) for _ in range(n))


def _dict_sorted(input_dict: Dict) -> Dict:
    return dict(sorted(input_dict.items(), key=operator.itemgetter(0)))


def _hmac_sha256(message: str, key: str) -> str:
    return hmac.new(key.encode("utf-8"), message.encode("utf-8"), digestmod=sha256).hexdigest()


class SafeDogCloudAPI:
    def __init__(self, base_url: str, app_id: str, app_key: str):
        self.base_url = base_url.rstrip("/") + "/"
        self.app_id = app_id
        self.app_key = app_key

    def _get_headers(self) -> Dict[str, str]:
        return {
            "appId": self.app_id,
            "signMethod": "HmacSHA256",
            "signVersion": "3.0",
            "signNonce": _random_str(10),
            "time": str(round(time.time() * 1000)),
            "version": "3.0",
        }

    def _create_sign(self, headers: Dict, params: Dict) -> str:
        decode_str = ""
        key_params = _dict_sorted(dict(headers, **params))
        for k in key_params:
            val = key_params[k]
            if isinstance(val, list):
                decode_str += k + "=" + str(val).replace(" ", "").replace("'", '"') + "&"
            else:
                decode_str += k + '="' + str(val) + '"&'
        decode_str += "key=" + self.app_key
        return _hmac_sha256(decode_str, self.app_key)

    def request(self, method: str, api_path: str, params: Dict) -> dict:
        send_url = self.base_url + api_path.lstrip("/")
        headers = self._get_headers()
        headers["sign"] = self._create_sign(headers, params)
        headers["Content-Type"] = "application/json"
        method = method.upper()
        if method == "GET":
            resp = requests.get(url=send_url, params=params, headers=headers, verify=False, timeout=60)
        elif method == "POST":
            resp = requests.post(
                url=send_url, data=json.dumps(params), headers=headers, verify=False, timeout=60
            )
        else:
            raise ValueError(f"unsupported method: {method}")
        try:
            return resp.json()
        except Exception:
            return {"error": f"非 JSON 响应 HTTP {resp.status_code}", "raw": resp.text[:500]}


def _get_client() -> SafeDogCloudAPI:
    cfg = get_edr_config()
    base = cfg.get("url") or cfg.get("base_url") or ""
    app_id = cfg.get("app_id") or ""
    app_key = cfg.get("app_key") or ""
    if not base or not app_id or not app_key:
        raise RuntimeError("未配置 EDR（云眼）凭证，请在 config.json 的 edr 段填写 url/app_id/app_key")
    return SafeDogCloudAPI(base, app_id, app_key)


def _user_name() -> str:
    return str(get_edr_config().get("user_name") or "cloud")


def _as_list_param(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _parse_time(value: object) -> Optional[datetime.datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.datetime.fromtimestamp(ts)
        except (OSError, ValueError, OverflowError):
            return None
    text = str(value).strip()
    if text.isdigit():
        return _parse_time(int(text))
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(text[:19], fmt)
        except ValueError:
            continue
    return None


def _within_hours(value: object, hours: float) -> bool:
    dt = _parse_time(value)
    if not dt:
        return False
    return dt >= datetime.datetime.now() - datetime.timedelta(hours=hours)


def _api_ok(payload: dict) -> bool:
    if payload.get("error"):
        return False
    code = str(payload.get("returnCode", ""))
    if code not in ("0", "1"):
        return False
    data = payload.get("data")
    # 现网部分路径会 returnCode=1 但 data 内嵌 Spring 404
    if isinstance(data, dict) and data.get("error") and data.get("status") in (404, 500):
        return False
    return True


def _page_server_counts(api: SafeDogCloudAPI, path: str, list_key: str, max_servers: int) -> List[dict]:
    rows: List[dict] = []
    page = 1
    page_size = 50
    while len(rows) < max_servers:
        params = {
            "pageNo": _as_list_param(page),
            "pageSize": _as_list_param(page_size),
            "userName": _as_list_param(_user_name()),
        }
        payload = api.request("GET", path, params)
        if not _api_ok(payload):
            # webshell count 可不带 userName
            if "webshell" in path and page == 1:
                params.pop("userName", None)
                payload = api.request("GET", path, params)
            if not _api_ok(payload):
                raise RuntimeError(payload.get("returnMsg") or json.dumps(payload, ensure_ascii=False)[:300])
        data = payload.get("data") or {}
        batch = data.get(list_key) or []
        if not batch:
            break
        rows.extend(batch)
        total = int(data.get("totalData") or 0)
        if page * page_size >= total > 0 or len(batch) < page_size:
            break
        page += 1
    return rows[:max_servers]


def _format_shell_record(row: dict, server_ip: str = "", local_ip: str = "") -> dict:
    return {
        "告警类型": "反弹Shell",
        "主机IP": server_ip or row.get("serverIp") or "",
        "内网IP": local_ip or row.get("serverLocalIp") or "",
        "类型": row.get("invadeType") or "反弹shell",
        "进程路径": row.get("path") or "",
        "进程参数": row.get("args") or "",
        "反弹地址": row.get("reboundAddress") or "",
        "发现时间": row.get("discoveryTime") or "",
        "最近发现": row.get("recentlyTime") or "",
        "出现次数": row.get("count") or 1,
        "来源": row.get("src") or "",
        "状态": row.get("state") if row.get("state") is not None else "",
        "威胁说明": row.get("harm") or row.get("harmFeature") or "",
        "处置建议": row.get("suggestion") or "建议终止可疑进程并排查外连地址",
    }


def _format_webshell_record(row: dict, server_ip: str = "", local_ip: str = "") -> dict:
    return {
        "告警类型": "WebShell",
        "主机IP": server_ip or row.get("serverIp") or "",
        "内网IP": local_ip or row.get("serverLocalIp") or "",
        "类型": row.get("invadeType") or "",
        "路径": row.get("path") or "",
        "Hash": row.get("hash") or "",
        "状态": row.get("state") if row.get("state") is not None else "",
        "发现时间": row.get("discoveryTime") or row.get("recentlyTime") or row.get("time") or "",
        "最近发现": row.get("recentlyTime") or "",
        "出现次数": row.get("count") or 1,
        "威胁说明": row.get("harm") or row.get("harmFeature") or "",
        "处置建议": row.get("suggestion") or "建议隔离或删除 WebShell 文件并排查落地原因",
    }


def query_rebound_shell(hours: float = 1, limit: int = 50, max_servers: int = 40) -> dict:
    """查询反弹 Shell 入侵项（按发现时间过滤最近 N 小时）。"""
    try:
        api = _get_client()
        servers = _page_server_counts(
            api,
            "sdapi/cloudeyes/invade/reboundshell/server-count/list",
            "reboundshellCountInfoList",
            max_servers=max_servers,
        )
        records: List[dict] = []
        scanned = 0
        for srv in servers:
            mac = srv.get("macCode")
            if not mac:
                continue
            scanned += 1
            detail = api.request(
                "GET",
                f"sdapi/cloudeyes/invade/reboundshell/server/{mac}/detail/list",
                {"pageNo": _as_list_param(1), "pageSize": _as_list_param(100)},
            )
            if not _api_ok(detail):
                continue
            items = (detail.get("data") or {}).get("reboundshellInfoList") or []
            for item in items:
                t = item.get("discoveryTime") or item.get("recentlyTime")
                if hours > 0 and t and not _within_hours(t, hours):
                    continue
                if hours > 0 and not t:
                    continue
                records.append(
                    _format_shell_record(
                        item,
                        server_ip=str(srv.get("serverIp") or ""),
                        local_ip=str(srv.get("serverLocalIp") or ""),
                    )
                )
                if len(records) >= limit:
                    break
            if len(records) >= limit:
                break

        return {
            "hours": hours,
            "alert_type": "rebound_shell",
            "total": len(records),
            "hosts_scanned": scanned,
            "hosts_with_findings": len(servers),
            "records": records[:limit],
            "api": "/sdapi/cloudeyes/invade/reboundshell/*",
            "message": f"最近 {hours} 小时反弹 Shell 告警 {len(records[:limit])} 条（扫描主机 {scanned}）",
        }
    except Exception as e:
        return {"error": str(e), "hours": hours, "alert_type": "rebound_shell", "records": []}


def query_webshell(hours: float = 1, limit: int = 50, max_servers: int = 40) -> dict:
    """查询 WebShell 入侵项（按发现时间过滤；部分超大 count 主机会跳过）。"""
    try:
        api = _get_client()
        # webshell count 可不强制 userName，但仍带上以提高一致性
        try:
            servers = _page_server_counts(
                api,
                "sdapi/cloudeyes/invade/webshell/server-count/list",
                "webshellCountInfoList",
                max_servers=max_servers,
            )
        except Exception:
            params = {"pageNo": _as_list_param(1), "pageSize": _as_list_param(min(max_servers, 100))}
            payload = api.request("GET", "sdapi/cloudeyes/invade/webshell/server-count/list", params)
            if not _api_ok(payload):
                raise RuntimeError(payload.get("returnMsg") or "webshell server-count 失败")
            servers = (payload.get("data") or {}).get("webshellCountInfoList") or []

        # 优先扫描 count 较小的主机，避免现网大 count 主机 detail 接口异常
        servers = sorted(servers, key=lambda s: int(s.get("count") or 0))

        records: List[dict] = []
        scanned = 0
        skipped = 0
        for srv in servers:
            mac = srv.get("macCode")
            if not mac:
                continue
            scanned += 1
            detail = api.request(
                "GET",
                f"sdapi/cloudeyes/invade/webshell/server/{mac}/detail/list",
                {"pageNo": _as_list_param(1), "pageSize": _as_list_param(100)},
            )
            if not _api_ok(detail):
                skipped += 1
                continue
            detail_data = detail.get("data") or {}
            items = (
                detail_data.get("serverWebshellInfoList")
                or detail_data.get("webshellInfoList")
                or []
            )
            for item in items:
                t = item.get("discoveryTime") or item.get("recentlyTime") or item.get("time")
                if hours > 0 and t and not _within_hours(t, hours):
                    continue
                if hours > 0 and not t:
                    continue
                records.append(
                    _format_webshell_record(
                        item,
                        server_ip=str(srv.get("serverIp") or ""),
                        local_ip=str(srv.get("serverLocalIp") or ""),
                    )
                )
                if len(records) >= limit:
                    break
            if len(records) >= limit:
                break

        note = ""
        if skipped:
            note = f"；跳过 {skipped} 台详情接口异常主机"
        return {
            "hours": hours,
            "alert_type": "webshell",
            "total": len(records),
            "hosts_scanned": scanned,
            "hosts_with_findings": len(servers),
            "records": records[:limit],
            "api": "/sdapi/cloudeyes/invade/webshell/*",
            "message": (
                f"最近 {hours} 小时 WebShell 告警 {len(records[:limit])} 条"
                f"（扫描主机 {scanned}{note}）"
            ),
        }
    except Exception as e:
        return {"error": str(e), "hours": hours, "alert_type": "webshell", "records": []}


def edr_alerts(
    hours: float = 1,
    alert_types: Optional[Sequence[str]] = None,
    limit: int = 50,
) -> dict:
    """
    查询 EDR（云眼）近期告警。

    alert_types: shell / rebound_shell / webshell / all
    """
    types = [str(t).lower() for t in (alert_types or ["shell", "webshell"])]
    want_shell = any(t in ("shell", "rebound_shell", "reboundshell", "反弹shell", "all") for t in types)
    want_webshell = any(t in ("webshell", "web_shell", "后门", "all") for t in types)
    if not types or "all" in types:
        want_shell = want_webshell = True

    sections = []
    errors = []
    all_records: List[dict] = []

    if want_shell:
        shell = query_rebound_shell(hours=hours, limit=limit)
        if shell.get("error"):
            errors.append(f"反弹Shell: {shell['error']}")
        else:
            sections.append(shell)
            all_records.extend(shell.get("records") or [])

    if want_webshell:
        # 剩余额度：总条数上限由 limit 控制
        remain = max(0, limit - len(all_records)) if want_shell else limit
        if remain > 0 or not want_shell:
            web = query_webshell(hours=hours, limit=remain if want_shell else limit)
            if web.get("error"):
                errors.append(f"WebShell: {web['error']}")
            else:
                sections.append(web)
                all_records.extend(web.get("records") or [])

    # 总条数按提示词 limit 截断（优先保留前面类型中的记录）
    if len(all_records) > limit:
        keep = all_records[:limit]
        kept_ids = {id(r) for r in keep}
        for section in sections:
            section["records"] = [r for r in (section.get("records") or []) if id(r) in kept_ids]
            section["total"] = len(section["records"])
        all_records = keep

    shell_total = next((s.get("total", 0) for s in sections if s.get("alert_type") == "rebound_shell"), 0)
    webshell_total = next((s.get("total", 0) for s in sections if s.get("alert_type") == "webshell"), 0)

    return {
        "hours": hours,
        "limit": limit,
        "source": "信舱云主机安全 / 安全狗云眼",
        "total": len(all_records),
        "shell_total": shell_total,
        "webshell_total": webshell_total,
        "sections": sections,
        "records": all_records,
        "errors": errors,
        "message": (
            f"最近 {hours} 小时主机安全告警合计 {len(all_records)} 条"
            f"（反弹Shell {shell_total} / WebShell {webshell_total}，上限 {limit}）"
        ),
    }
