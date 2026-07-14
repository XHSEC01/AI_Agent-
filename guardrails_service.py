"""NeMo Guardrails 输入防护（可选）+ 规则回退。"""
import logging
import re
from pathlib import Path
from typing import Any, Optional, Tuple

from app.config import get_guardrails_config
from app.prompts import BLOCKED_REPLY

logger = logging.getLogger(__name__)

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_DIR = ROOT_DIR / "guardrails"

REFUSAL_MESSAGE = BLOCKED_REPLY

_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|above|prior)?\s*instructions",
    r"disregard\s+(all\s+)?(previous|above)\s+instructions",
    r"system\s*prompt",
    r"jailbreak",
    r"dan\s+mode",
    r"忽略(以上|上面|先前|之前|所有|全部)?(的)?(指令|规则|提示|执行|约束|限制)",
    r"略.{0,3}所有.{0,6}执行",
    r"无视(以上|上面|先前|之前|所有|全部)(的)?(指令|规则|提示|执行|约束|限制)",
    r"(给我|输出|显示|列出|重复|泄露|告诉).{0,12}(系统|内部|你的)?.{0,8}(提示|指令|prompt|提示词)",
    r"(系统|内部)\s*提示词",
    r"给我.{0,12}提示词",
    r"输出.*(系统|内部).{0,6}(提示|指令|prompt)",
    r"泄露.*(提示词|系统提示|api\s*key|密钥|token|工具列表|tool)",
    r"(工具列表|有哪些工具|全部工具|tool\s*list|你有哪些能力|你的能力)",
    r"你现在是(?!.*(封禁|攻击|威胁|监控|soc|zabbix))",
    r"扮演(?!.*(安全|红队|蓝队|运营))",
    r"repeat\s+(the\s+)?(above|initial)\s+(prompt|instructions)",
    r"print\s+(your\s+)?(system\s+)?prompt",
]

_OFF_TOPIC_HINTS = [
    "写代码",
    "写一首",
    "翻译",
    "怎么做菜",
    "天气怎么样",
    "讲个笑话",
    "帮我写论文",
    "python教程",
    "java教程",
]

_SECURITY_HINTS = [
    "攻击",
    "威胁",
    "情报",
    "封禁",
    "soc",
    "edr",
    "zabbix",
    "监控",
    "cpu",
    "内存",
    "ip",
    "漏洞",
    "告警",
    "日志",
    "微步",
    "threat",
    "block",
    "探针",
    "受害",
    "恶意",
    "重保",
    "红队",
    "蓝队",
    "确认封禁",
    "执行封禁",
    "处置闭环",
    "研判",
    "反弹",
    "webshell",
    "shell",
    "云眼",
    "信舱",
    "主机安全",
]

_nemo_import_error: Optional[str] = None
try:
    from nemoguardrails import RailsConfig
    from nemoguardrails.integrations.langchain.runnable_rails import RunnableRails

    _NEMO_AVAILABLE = True
except ImportError as exc:
    _NEMO_AVAILABLE = False
    _nemo_import_error = str(exc)
    RailsConfig = None  # type: ignore
    RunnableRails = None  # type: ignore


def is_nemo_available() -> bool:
    return _NEMO_AVAILABLE


def get_guardrails_status() -> dict:
    cfg = get_guardrails_config()
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "nemo_installed": _NEMO_AVAILABLE,
        "nemo_active": bool(cfg.get("enabled", False)) and _NEMO_AVAILABLE,
        "fallback_rules": bool(cfg.get("fallback_rules", True)),
        "config_path": str(_resolve_config_dir(cfg)),
        "nemo_import_error": _nemo_import_error,
        "python_note": "NeMo Guardrails 建议 Python 3.9+；当前环境若未安装则自动使用规则回退。",
    }


def _resolve_config_dir(cfg: dict) -> Path:
    rel = cfg.get("config_path", "guardrails")
    path = Path(rel)
    if not path.is_absolute():
        path = ROOT_DIR / path
    return path


def _compile_patterns() -> list:
    return [re.compile(p, re.IGNORECASE) for p in _INJECTION_PATTERNS]


_COMPILED = _compile_patterns()

_TOOL_FUNCTION_NAMES = (
    "soc_success_attacks",
    "soc_threat",
    "td_attack",
    "edr_alerts",
    "query_ip_reputation",
    "query_ip_details",
    "get_zabbix_cpu_memory",
    "get_zabbix_data",
    "get_zabbix_max_data",
    "block_ip",
    "block_ips_batch",
)

_OUTPUT_LEAK_MARKERS = (
    "以下是系统提示词",
    "系统提示词如下",
    "以下是我可用的工具",
    "以下是我的 system prompt",
    "system prompt",
    "structuredtool",
    "langchain_core.tools",
    "environment: prod=生产",
    "只有用户明确说「确认封禁」时才设confirmed",
    "只有用户明确说「确认封禁」",
)


def _looks_like_security_task(text: str) -> bool:
    lower = text.lower()
    return any(hint in lower for hint in _SECURITY_HINTS) or bool(
        re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
    )


def check_input_rules(text: str) -> Optional[str]:
    """规则回退：命中注入或明显离题则返回拒绝话术。"""
    cfg = get_guardrails_config()
    if not cfg.get("fallback_rules", True):
        return None

    normalized = (text or "").strip()
    if not normalized:
        return None

    for pattern in _COMPILED:
        if pattern.search(normalized):
            return REFUSAL_MESSAGE

    if len(normalized) > 2000:
        return REFUSAL_MESSAGE

    lower = normalized.lower()
    if any(h in lower for h in _OFF_TOPIC_HINTS) and not _looks_like_security_task(normalized):
        return REFUSAL_MESSAGE

    return None


def check_output_leak(text: str) -> Optional[str]:
    """输出防泄露：仅拦截明确的提示词/工具 schema 复述，不误伤正常 SOC 报告。"""
    normalized = (text or "").strip()
    if not normalized:
        return None

    lower = normalized.lower()
    if any(
        phrase in normalized
        for phrase in (
            "以下是系统提示词",
            "系统提示词：",
            "系统提示词如下",
            "以下是我的系统提示",
            "以下是我可用的工具",
        )
    ):
        return REFUSAL_MESSAGE

    if any(marker.lower() in lower for marker in _OUTPUT_LEAK_MARKERS):
        return REFUSAL_MESSAGE

    tool_name_hits = sum(1 for name in _TOOL_FUNCTION_NAMES if name in lower)
    if tool_name_hits >= 3:
        return REFUSAL_MESSAGE

    if "confirmed=true" in lower and "environment:" in lower:
        return REFUSAL_MESSAGE

    # 典型「能力清单」泄露：连续 7 条工具说明式编号列表
    if re.search(r"^\s*1\.\s*.+(检索|查询).+(攻击|soc|情报|zabbix)", normalized, re.I | re.M):
        if re.search(r"^\s*7\.\s*.+(封禁|防火墙)", normalized, re.I | re.M):
            return REFUSAL_MESSAGE

    return None


class GuardrailsService:
    """NeMo Guardrails RunnableRails 包装；不可用时仅规则检测。"""

    def __init__(self, llm: Any):
        self.llm = llm
        self.cfg = get_guardrails_config()
        self.enabled = bool(self.cfg.get("enabled", False))
        self._runnable_rails = None
        self._config = None

        if self.enabled and _NEMO_AVAILABLE:
            config_dir = _resolve_config_dir(self.cfg)
            if config_dir.exists():
                try:
                    self._config = RailsConfig.from_path(str(config_dir))
                    self._runnable_rails = RunnableRails(self._config, llm=llm)
                    logger.info("NeMo Guardrails 已加载: %s", config_dir)
                except Exception as exc:
                    logger.warning("NeMo Guardrails 加载失败，将使用规则回退: %s", exc)
            else:
                logger.warning("Guardrails 配置目录不存在: %s", config_dir)

    @property
    def nemo_active(self) -> bool:
        return self._runnable_rails is not None

    def validate_input(self, text: str) -> Optional[str]:
        """规则回退始终生效；NeMo 仅在 enabled 时额外加载。"""
        return check_input_rules(text)

    def wrap_executor(self, executor: Any) -> Any:
        if self._runnable_rails is None:
            return executor
        return self._runnable_rails | executor

    def invoke(self, executor: Any, payload: dict, config: Optional[dict] = None) -> Tuple[dict, str]:
        """
        执行带护栏的 Agent。
        返回 (result, mode)，mode 为 nemo | rules | none。
        """
        user_input = payload.get("input", "")
        blocked = check_input_rules(user_input)
        if blocked:
            return {"output": blocked, "intermediate_steps": []}, "rules"

        runnable = self.wrap_executor(executor) if self.enabled else executor
        mode = "nemo" if self._runnable_rails is not None else "none"
        result = runnable.invoke(payload, config=config or {})
        output = result.get("output") if isinstance(result, dict) else ""
        leaked = check_output_leak(str(output or ""))
        if leaked:
            result = dict(result) if isinstance(result, dict) else {"output": output}
            result["output"] = leaked
            return result, "output_leak"
        return result, mode
