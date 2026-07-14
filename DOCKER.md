# Docker 部署（重保蓝队安全助手）

## 前置

1. 安装 Docker / Docker Compose
2. 准备 `config.json`（可从 `config.example.json` 复制并填写）

```bash
cp config.example.json config.json
# 编辑 config.json：智谱、SOC、EDR、微步、Zabbix、防火墙等凭证
```

## 启动

```bash
docker compose up -d --build
```

浏览器访问：http://localhost:8080

查看日志：

```bash
docker compose logs -f blue-team-assistant
```

停止：

```bash
docker compose down
```

## 说明

| 项 | 说明 |
|----|------|
| 端口 | 容器 `8080` → 宿主机 `8080` |
| 配置 | `./config.json` 以只读方式挂载进容器 |
| 审计库 | `./data` 持久化挂载 |
| 健康检查 | `GET /api/health` |

### 内网设备访问

容器需能访问 SOC / EDR / 防火墙等内网地址（见 `config.json`）。  
若容器内访问不通：

- **Linux**：可在 `docker-compose.yml` 启用 `network_mode: host`（并去掉 `ports`）
- **Docker Desktop**：确认宿主机路由可达内网；必要时用宿主机 VPN / 专线

### 重建镜像

```bash
docker compose build --no-cache
docker compose up -d
```
