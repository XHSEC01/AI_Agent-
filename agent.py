import json
from typing import Any, Callable, Dict, List, Optional

from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_openai import ChatOpenAI

from app.callbacks import AgentMetricsCallback
from app.config import get_zhipu_config
from app.request_context import clear_request_context, set_request_context
from app.guardrails_service import GuardrailsService, check_input_rules, check_output_leak
from app.prompts import BLOCKED_REPLY, SYSTEM_PROMPT
from app.block_service import enforce_block_api, execute_confirmed_block, is_confirmed_block_request
from app.dispose_playbook_service import (
    execute_dispose_playbook,
    execute_playbook_confirmed_blocks,
    is_dispose_playbook_query,
    is_playbook_block_cancel,
    is_playbook_block_confirm,
)
from app.threat_intel_service import (
    build_intel_response,
    enforce_threatbook_api,
    extract_ips,
    is_threatbook_only,
)
from app.soc_report_service import (
    enforce_soc_report,
    execute_soc_ip_attack,
    execute_soc_success_window,
    is_soc_ip_attack_query,
    is_soc_success_window_query,
)
from app.edr_report_service import enforce_edr_report, execute_edr_alerts, is_edr_alert_query
from app.tools.langchain_tools import get_langchain_tools

MAX_ITERATIONS = 8


class SecurityAgent:
    """基于 LangChain Tool Calling Agent 的安全助手。"""

    def __init__(self):
        cfg = get_zhipu_config()
        api_key = cfg.get("api_key", "")
        if not api_key or api_key.startswith("YOUR_"):
            raise ValueError(
                "未配置智谱 AI API Key。请在 config.json 的 zhipu.api_key 填写，"
                "或设置环境变量 ZHIPUAI_API_KEY"
            )

        base_url = cfg.get("base_url", "https://open.bigmodel.cn/api/paas/v4/")
        if base_url.endswith("/chat/completions"):
            base_url = base_url.replace("/chat/completions", "/")

        self.llm = ChatOpenAI(
            model=cfg["model"],
            api_key=api_key,
            base_url=base_url,
            temperature=0.3,
        )
        self.tools = get_langchain_tools()

        prompt = ChatPromptTemplate.from_messages(
            [
                ("system", SYSTEM_PROMPT),
                MessagesPlaceholder(variable_name="chat_history", optional=True),
                ("human", "{input}"),
                MessagesPlaceholder(variable_name="agent_scratchpad"),
            ]
        )

        agent = create_tool_calling_agent(self.llm, self.tools, prompt)
        self.executor = AgentExecutor(
            agent=agent,
            tools=self.tools,
            verbose=False,
            max_iterations=MAX_ITERATIONS,
            handle_parsing_errors=True,
            return_intermediate_steps=True,
        )
        self.guardrails = GuardrailsService(self.llm)

    def chat(
        self,
        messages: List[dict],
        on_progress: Optional[Callable[[dict], None]] = None,
        operator: str = "",
        client_ip: str = "",
    ) -> dict:
        set_request_context(operator=operator, client_ip=client_ip)
        try:
            return self._chat_impl(messages, on_progress)
        finally:
            clear_request_context()

    def _chat_impl(
        self,
        messages: List[dict],
        on_progress: Optional[Callable[[dict], None]] = None,
    ) -> dict:
        if not messages:
            return {
                "reply": "请输入问题",
                "tool_steps": [],
                "history": [],
                "progress": [],
                "token_usage": _empty_usage(),
                "threat_intel": None,
            }

        chat_history = []
        for msg in messages[:-1]:
            role, content = msg.get("role"), msg.get("content", "")
            if role == "user":
                chat_history.append(HumanMessage(content=content))
            elif role == "assistant":
                chat_history.append(AIMessage(content=content))

        user_input = messages[-1]["content"]
        early_progress: List[dict] = []

        def _track_progress(event: dict):
            early_progress.append(event)
            if on_progress:
                on_progress(event)

        _track_progress({"stage": "start", "status": "running", "message": "开始分析任务…"})
        _track_progress(
            {
                "stage": "guardrails",
                "status": "running",
                "message": "NeMo Guardrails 输入检测…"
                if self.guardrails.nemo_active
                else "规则引擎输入检测…",
            }
        )

        early_blocked = check_input_rules(user_input)
        if early_blocked:
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "输入已拦截，未调用 Agent",
                }
            )
            _track_progress({"stage": "finish", "status": "done", "message": "已拒绝该请求"})
            return {
                "reply": early_blocked,
                "tool_steps": [],
                "history": self._build_history(messages, early_blocked),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": None,
                "block_result": None,
            }

        # 确认封禁：直连防火墙 API，不经过 LLM
        if is_confirmed_block_request(user_input):
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "确认封禁直连防火墙 API（不经过模型）",
                }
            )
            _track_progress(
                {
                    "stage": "tool",
                    "status": "running",
                    "tool": "firewall_api",
                    "message": "正在调用 NG 防火墙封禁接口…",
                }
            )
            direct = execute_confirmed_block(user_input)
            _track_progress(
                {
                    "stage": "tool",
                    "status": "done",
                    "tool": "firewall_api",
                    "message": "防火墙 API 调用完成",
                }
            )
            _track_progress({"stage": "finish", "status": "done", "message": "封禁流程结束"})
            return {
                "reply": direct["reply"],
                "tool_steps": direct["tool_steps"],
                "history": self._build_history(messages, direct["reply"]),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": None,
                "block_result": direct.get("block_result"),
            }

        # 处置闭环：对上一轮待封禁列表回复「否」→ 取消
        if is_playbook_block_cancel(user_input, messages):
            reply = "【处置闭环】已取消封禁，未调用防火墙。"
            _track_progress({"stage": "finish", "status": "done", "message": "已取消封禁"})
            return {
                "reply": reply,
                "tool_steps": [],
                "history": self._build_history(messages, reply),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": None,
                "block_result": None,
            }

        # 处置闭环：对上一轮待封禁恶意 IP 回复「是/确认封禁」→ 执行
        if is_playbook_block_confirm(user_input, messages):
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "处置闭环确认封禁（不经过模型）",
                }
            )
            direct = execute_playbook_confirmed_blocks(
                user_input, messages=messages, on_progress=_track_progress
            )
            _track_progress({"stage": "finish", "status": "done", "message": "处置闭环封禁结束"})
            return {
                "reply": direct["reply"],
                "tool_steps": direct["tool_steps"],
                "history": self._build_history(messages, direct["reply"]),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": direct.get("threat_intel"),
                "block_result": direct.get("block_result"),
            }

        # 处置闭环：日志研判 → 情报分析 → 询问封禁（优先于单独查攻击成功）
        if is_dispose_playbook_query(user_input):
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "处置闭环：日志研判 → 情报 → 封禁确认",
                }
            )
            direct = execute_dispose_playbook(
                user_input, on_progress=_track_progress
            )
            _track_progress({"stage": "finish", "status": "done", "message": "处置闭环报告已生成"})
            return {
                "reply": direct["reply"],
                "tool_steps": direct["tool_steps"],
                "history": self._build_history(messages, direct["reply"]),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": direct.get("threat_intel"),
                "block_result": direct.get("block_result"),
            }

        # SOC 攻击成功（按时间窗口）：直连 SOC API，完整输出误报研判/数据包
        if is_soc_success_window_query(user_input):
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "SOC 攻击成功查询直连 API（不经过模型）",
                }
            )
            _track_progress(
                {
                    "stage": "tool",
                    "status": "running",
                    "tool": "soc_api",
                    "message": "正在查询 SOC 攻击成功日志…",
                }
            )
            direct = execute_soc_success_window(user_input, limit=30)
            _track_progress(
                {"stage": "tool", "status": "done", "tool": "soc_api", "message": "SOC 查询完成"}
            )
            _track_progress({"stage": "finish", "status": "done", "message": "报告已生成"})
            return {
                "reply": direct["reply"],
                "tool_steps": direct["tool_steps"],
                "history": self._build_history(messages, direct["reply"]),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": None,
                "block_result": None,
            }

        # EDR 告警（反弹 Shell / WebShell）：直连云眼 API
        if is_edr_alert_query(user_input):
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "主机安全告警直连查询（按提示词解析时间窗/条数）",
                }
            )
            _track_progress(
                {
                    "stage": "tool",
                    "status": "running",
                    "tool": "edr_api",
                    "message": "正在按提示词查询主机安全告警…",
                }
            )
            direct = execute_edr_alerts(user_input)
            _track_progress(
                {
                    "stage": "tool",
                    "status": "done",
                    "tool": "edr_api",
                    "message": "主机安全查询完成",
                }
            )
            _track_progress({"stage": "finish", "status": "done", "message": "报告已生成"})
            return {
                "reply": direct["reply"],
                "tool_steps": direct["tool_steps"],
                "history": self._build_history(messages, direct["reply"]),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": None,
                "block_result": None,
            }

        # SOC 单 IP 攻击记录：直连 API
        if is_soc_ip_attack_query(user_input) and not is_threatbook_only(user_input):
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "SOC IP 攻击日志直连 API（不经过模型）",
                }
            )
            direct = execute_soc_ip_attack(user_input, limit=15)
            _track_progress({"stage": "finish", "status": "done", "message": "报告已生成"})
            return {
                "reply": direct["reply"],
                "tool_steps": direct["tool_steps"],
                "history": self._build_history(messages, direct["reply"]),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "threat_intel": None,
                "block_result": None,
            }

        # 威胁情报：直连微步 API，不经过 LLM
        if is_threatbook_only(user_input):
            ip = extract_ips(user_input)[0]
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "威胁情报直连微步 API（不经过模型）",
                }
            )
            _track_progress(
                {
                    "stage": "tool",
                    "status": "done",
                    "tool": "threatbook_api",
                    "message": f"正在查询微步威胁情报 {ip}…",
                }
            )
            direct = build_intel_response(ip)
            _track_progress({"stage": "finish", "status": "done", "message": "微步 API 查询完成"})
            return {
                **direct,
                "history": self._build_history(messages, direct["reply"]),
                "progress": early_progress,
                "token_usage": _empty_usage(),
                "block_result": None,
            }

        metrics = AgentMetricsCallback(on_progress=_track_progress)

        try:
            result, guard_mode = self.guardrails.invoke(
                self.executor,
                {"input": user_input, "chat_history": chat_history},
                config={"callbacks": [metrics]},
            )
        except Exception as e:
            err = f"Agent 执行失败: {e}"
            return {
                "reply": err,
                "tool_steps": [],
                "history": self._build_history(messages, err),
                "progress": metrics.progress,
                "token_usage": metrics.token_usage,
                "threat_intel": None,
            }

        if guard_mode == "rules" and not result.get("intermediate_steps"):
            _track_progress(
                {"stage": "guardrails", "status": "done", "message": "输入已拦截，未调用 Agent"}
            )
        elif guard_mode == "output_leak":
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": "输出已拦截（检测到内部信息泄露）",
                }
            )
        elif guard_mode != "none":
            _track_progress(
                {
                    "stage": "guardrails",
                    "status": "done",
                    "message": f"输入检测通过（{guard_mode}）",
                }
            )

        reply = result.get("output") or ""
        leaked = check_output_leak(reply)
        if leaked:
            reply = leaked

        tool_steps = self._format_steps(result.get("intermediate_steps", []))
        threat_is_malicious = None
        block_result = None

        if reply != BLOCKED_REPLY:
            reply, threat_is_malicious, intel_steps = enforce_threatbook_api(user_input, reply)
            if intel_steps:
                tool_steps = intel_steps + tool_steps
                _track_progress(
                    {
                        "stage": "tool",
                        "status": "done",
                        "tool": "threatbook_api",
                        "message": "威胁情报已由微步 API 返回（模型不可编造）",
                    }
                )
            reply, block_result, block_steps = enforce_block_api(
                user_input, reply, result.get("intermediate_steps", [])
            )
            if block_steps:
                tool_steps = block_steps + tool_steps
                _track_progress(
                    {
                        "stage": "tool",
                        "status": "done",
                        "tool": "firewall_api",
                        "message": "封禁结果来自防火墙 API（模型不可编造）",
                    }
                )
            reply, soc_steps = enforce_soc_report(
                user_input, reply, result.get("intermediate_steps", [])
            )
            if soc_steps:
                tool_steps = soc_steps + tool_steps
                _track_progress(
                    {
                        "stage": "tool",
                        "status": "done",
                        "tool": "soc_api",
                        "message": "SOC 报告已用工具结果格式化（含误报研判）",
                    }
                )
            reply, edr_steps = enforce_edr_report(
                user_input, reply, result.get("intermediate_steps", [])
            )
            if edr_steps:
                tool_steps = edr_steps + tool_steps
                _track_progress(
                    {
                        "stage": "tool",
                        "status": "done",
                        "tool": "edr_api",
                        "message": "EDR 报告已用云眼 API 结果格式化",
                    }
                )

        if reply == BLOCKED_REPLY and guard_mode == "output_leak":
            _track_progress({"stage": "finish", "status": "done", "message": "输出已拦截"})
        elif reply == BLOCKED_REPLY and not tool_steps:
            _track_progress({"stage": "finish", "status": "done", "message": "已拒绝该请求"})
        else:
            _track_progress({"stage": "finish", "status": "running", "message": "正在生成最终结论…"})
        history = self._build_history(messages, reply)

        token_usage = metrics.token_usage
        if token_usage["total_tokens"] == 0:
            token_usage = _estimate_tokens(messages, reply, tool_steps)

        return {
            "reply": reply,
            "tool_steps": tool_steps,
            "history": history,
            "progress": early_progress + metrics.progress,
            "token_usage": token_usage,
            "threat_intel": (
                {"is_malicious": threat_is_malicious, "highlight": bool(threat_is_malicious)}
                if threat_is_malicious is not None
                else None
            ),
            "block_result": block_result,
        }

    @staticmethod
    def _format_steps(intermediate_steps: list) -> List[dict]:
        steps = []
        for action, observation in intermediate_steps:
            tool_input = action.tool_input
            if isinstance(tool_input, str):
                try:
                    tool_input = json.loads(tool_input)
                except (json.JSONDecodeError, TypeError):
                    pass
            steps.append(
                {
                    "tool": action.tool,
                    "arguments": tool_input,
                    "result_preview": SecurityAgent._preview(observation),
                }
            )
        return steps

    @staticmethod
    def _preview(result: Any, max_len: int = 200) -> str:
        text = json.dumps(result, ensure_ascii=False, default=str)
        if isinstance(result, str):
            text = result
        return text if len(text) <= max_len else text[:max_len] + "..."

    @staticmethod
    def _build_history(messages: List[dict], reply: str) -> List[dict]:
        history = []
        for msg in messages:
            if msg.get("role") in ("user", "assistant"):
                history.append({"role": msg["role"], "content": msg.get("content", "")})
        history.append({"role": "assistant", "content": reply})
        return history


def _empty_usage() -> Dict[str, int]:
    return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}


def _estimate_tokens(messages: List[dict], reply: str, tool_steps: List[dict]) -> Dict[str, Any]:
    """API 未返回 usage 时粗略估算（中文约 1.5 字符/token）。"""
    prompt_chars = sum(len(m.get("content", "")) for m in messages)
    prompt_chars += sum(len(json.dumps(s, ensure_ascii=False)) for s in tool_steps)
    completion_chars = len(reply)
    prompt_tokens = max(1, int(prompt_chars / 1.5))
    completion_tokens = max(1, int(completion_chars / 1.5))
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
        "estimated": True,
    }
