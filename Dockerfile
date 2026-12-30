# 通用 Dockerfile：适用于 Render(Docker 运行时)、Zeabur、自建服务器等任何支持 Docker 的平台。
# 平台会注入 PORT 环境变量（未注入时默认 8787）；要持久化请配置 UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN。
FROM python:3.12-slim

WORKDIR /app

COPY index.html server.py requirements.txt ./
COPY assets ./assets

ENV PORT=8080
EXPOSE 8080

CMD ["python", "server.py"]