import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT_DIR / "config.json"

_config: Optional[Dict[str, Any]] = None


def load_config() -> Dict[str, Any]:
    global _config
    if _config is not None:
        return _config

    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, encoding="utf-8") as f:
            _config = json.load(f)
    else:
        _config = {}

    # 兼容旧版 soc/config.json
    legacy_soc = ROOT_DIR / "soc" / "config.json"
    if legacy_soc.exists() and not _config.get("soc", {}).get("token"):
        with open(legacy_soc, encoding="utf-8") as f:
            legacy = json.load(f)
        _config.setdefault("soc", {})
        _config["soc"].setdefault("url", "https://soc.example.local")
        _config["soc"].setdefault("token", legacy.get("token", ""))

    # 兼容旧版 ip封禁/config.json
    legacy_fw = ROOT_DIR / "ip封禁" / "config.json"
    if legacy_fw.exists():
        with open(legacy_fw, encoding="utf-8") as f:
            legacy_fw_cfg = json.load(f)
        _config.setdefault("firewall", {})
        fw = _config["firewall"]
        fw.setdefault("username", legacy_fw_cfg.get("NXSECAPI_USERNAME", ""))
        fw.setdefault("password", legacy_fw_cfg.get("NXSECAPI_PASSWORD", ""))
        fw.setdefault("environments", {})
        fw["environments"].setdefault("prod", {"url": "https://fw-prod.example.local:4586"})
        fw["environments"].setdefault("dr", {"url": "https://fw-dr.example.local:8080"})

    return _config


def get_zhipu_config() -> Dict[str, str]:
    cfg = load_config().get("zhipu", {})
    api_key = os.environ.get("ZHIPUAI_API_KEY") or cfg.get("api_key", "")
    return {
        "api_key": api_key,
        "model": cfg.get("model", "glm-4-flash"),
        "base_url": cfg.get("base_url", "https://open.bigmodel.cn/api/paas/v4/"),
    }


def get_soc_config() -> dict:
    return load_config().get("soc", {})


def get_threatbook_config() -> dict:
    return load_config().get("threatbook", {})


def get_zabbix_config() -> dict:
    return load_config().get("zabbix", {})


def get_firewall_config() -> dict:
    return load_config().get("firewall", {})


def get_edr_config() -> dict:
    """信舱云主机安全 / 安全狗云眼 API 配置。"""
    return load_config().get("edr", {})


def get_guardrails_config() -> dict:
    defaults = {
        "enabled": True,
        "config_path": "guardrails",
        "fallback_rules": True,
    }
    cfg = load_config().get("guardrails", {})
    merged = {**defaults, **cfg}
    return merged


def get_audit_config() -> dict:
    defaults = {
        "db_path": "data/audit.db",
        "require_operator_for_block": True,
    }
    cfg = load_config().get("audit", {})
    return {**defaults, **cfg}
