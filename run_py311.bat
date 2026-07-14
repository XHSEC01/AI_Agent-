@echo off
cd /d "%~dp0"

if not exist ".venv311\Scripts\python.exe" (
  echo [1/3] 创建 Python 3.11 虚拟环境...
  py -3.11 -m venv .venv311
  if errorlevel 1 (
    echo 错误: 未找到 Python 3.11，请先安装 py -3.11
    exit /b 1
  )
  echo [2/3] 安装依赖...
  .venv311\Scripts\python.exe -m pip install --upgrade pip
  .venv311\Scripts\pip.exe install -r requirements.txt
  echo 可选: 安装 NeMo Guardrails 需先安装 Visual C++ Build Tools
  echo       .venv311\Scripts\pip.exe install "nemoguardrails>=0.10.1,<0.11"
) else (
  echo 使用已有虚拟环境 .venv311
)

echo [3/3] 启动服务 http://0.0.0.0:8080
.venv311\Scripts\python.exe run.py
