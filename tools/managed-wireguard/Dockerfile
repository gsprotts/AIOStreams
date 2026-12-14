FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY gateway.py .
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "/app/gateway.py"]
CMD ["serve"]
