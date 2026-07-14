# 重保蓝队安全助手 (AI Agent)

基于大模型的蓝队安全运营助手：用自然语言查询攻击日志、EDR 主机告警、威胁情报、主机监控，并支持防火墙 IP 封禁（需人工确认）。

## 功能

- SOC 攻击日志 / 告警检索与结构化研判
- EDR（云眼）反弹 Shell / WebShell 告警查询
- 微步 ThreatBook IP 威胁情报（直连 API，禁止模型编造）
- Zabbix CPU / 内存 / 流量监控
- 防火墙 IP 封禁（操作人登记 + 二次确认 + 审计）
- 输入护栏：拒绝闲聊与提示词注入

## 快速开始

### 1. 环境

- Python 3.9+（推荐 3.11）
- 可访问智谱 AI，以及你方 SOC / EDR / Zabbix / 防火墙等 API

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. 配置

```bash
cp config.example.json config.json
```

编辑 `config.json`，填写各平台地址与凭证。也可用环境变量覆盖智谱 Key：

```bash
set ZHIPUAI_API_KEY=your-key   # Windows
export ZHIPUAI_API_KEY=your-key  # Linux / macOS
```

**切勿将真实 `config.json` 提交到 Git。**

### 3. 启动

```bash
python run.py
```

浏览器打开 http://127.0.0.1:8080

Windows 也可直接运行 `run_py311.bat`。

### Docker

见 [DOCKER.md](DOCKER.md)。

## 目录结构

```text
├── app/                 # FastAPI + Agent + 工具
├── guardrails/          # NeMo Guardrails 配置（可选）
├── data/                # 审计库目录
├── docs/                # 技术说明
├── config.example.json  # 配置模板
├── run.py               # 启动入口
├── Dockerfile
└── docker-compose.yml
```

## 安全说明

本仓库已做脱敏处理：

- 不包含真实 API Key / Token / 密码
- 配置与代码中的内网地址已替换为 `*.example.local` 占位符
- 未收录专有厂商手册、设备清单、本地审计库与运行时密钥

部署时请自行填写内网真实地址与凭证，并做好权限与网络安全隔离。

## License

仅供学习与授权环境下的安全运营使用。请遵守当地法律法规与所在组织的安全策略。
