"""启动 AI 安全助手 Web 服务。"""
import sys

import uvicorn

if __name__ == "__main__":
    if sys.version_info < (3, 9):
        print(
            "警告: 当前 Python %s 无法加载 NeMo Guardrails，请使用 run_py311.bat 启动。"
            % sys.version.split()[0]
        )
    uvicorn.run("app.main:app", host="0.0.0.0", port=8080, reload=False)
