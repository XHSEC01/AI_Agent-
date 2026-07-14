"""当前 HTTP 请求上下文（操作人、来源 IP）。"""
from contextvars import ContextVar
from typing import Optional

_operator: ContextVar[str] = ContextVar("operator", default="")
_client_ip: ContextVar[str] = ContextVar("client_ip", default="")


def set_request_context(operator: str = "", client_ip: str = "") -> None:
    _operator.set((operator or "").strip())
    _client_ip.set((client_ip or "").strip())


def get_operator() -> str:
    return _operator.get()


def get_client_ip() -> str:
    return _client_ip.get()


def clear_request_context() -> None:
    _operator.set("")
    _client_ip.set("")
