"""LangChain 回调：分析进度与 Token 统计。"""
from typing import Any, Callable, Dict, List, Optional

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.outputs import LLMResult

ProgressFn = Optional[Callable[[dict], None]]


class AgentMetricsCallback(BaseCallbackHandler):
    def __init__(self, on_progress: ProgressFn = None):
        self.on_progress = on_progress
        self.progress: List[dict] = []
        self.token_usage: Dict[str, int] = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        }

    def _emit(self, event: dict):
        self.progress.append(event)
        if self.on_progress:
            self.on_progress(event)

    def on_llm_start(self, serialized: dict, prompts: List[str], **kwargs: Any):
        self._emit({"stage": "llm", "status": "running", "message": "AI 正在分析推理…"})

    def on_llm_end(self, response: LLMResult, **kwargs: Any):
        if self.progress and self.progress[-1].get("stage") == "llm":
            self.progress[-1]["status"] = "done"
        self._accumulate_tokens(response)
        self._emit({"stage": "llm", "status": "done", "message": "AI 推理完成"})

    def on_tool_start(self, serialized: dict, input_str: str, **kwargs: Any):
        name = serialized.get("name", "tool")
        self._emit(
            {
                "stage": "tool",
                "status": "running",
                "tool": name,
                "message": f"正在调用工具 {name}…",
            }
        )

    def on_tool_end(self, output: str, **kwargs: Any):
        if self.progress and self.progress[-1].get("stage") == "tool":
            self.progress[-1]["status"] = "done"
            self.progress[-1]["message"] = f"工具 {self.progress[-1].get('tool', '')} 执行完成"

    def on_tool_error(self, error: BaseException, **kwargs: Any):
        if self.progress and self.progress[-1].get("stage") == "tool":
            self.progress[-1]["status"] = "error"
            self.progress[-1]["message"] = f"工具调用失败: {error}"

    def _accumulate_tokens(self, response: LLMResult):
        if response.llm_output:
            usage = response.llm_output.get("token_usage") or response.llm_output.get("usage") or {}
            self._add_usage(usage)

        for gen_list in response.generations:
            for gen in gen_list:
                message = getattr(gen, "message", None)
                if message is None:
                    continue
                meta = getattr(message, "response_metadata", None) or {}
                usage = meta.get("token_usage") or meta.get("usage") or {}
                self._add_usage(usage)

    def _add_usage(self, usage: dict):
        if not usage:
            return
        self.token_usage["prompt_tokens"] += int(usage.get("prompt_tokens", 0) or 0)
        self.token_usage["completion_tokens"] += int(usage.get("completion_tokens", 0) or 0)
        total = usage.get("total_tokens")
        if total:
            self.token_usage["total_tokens"] += int(total)
        else:
            self.token_usage["total_tokens"] += int(usage.get("prompt_tokens", 0) or 0) + int(
                usage.get("completion_tokens", 0) or 0
            )
