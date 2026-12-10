# Verdictlog: ledger server, witness and CLI in one image.
#   docker build -t verdictlog .
#   docker run -p 8030:8030 -v verdictlog-data:/data verdictlog
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY verdictlog ./verdictlog
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    VL_DATABASE_URL=sqlite:////data/verdictlog.db \
    VL_KEYS_DIR=/data/keys
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir "$(ls /tmp/*.whl)[server,postgres]" && rm /tmp/*.whl \
 && useradd --system --uid 10001 --home /data verdictlog \
 && mkdir -p /data && chown verdictlog /data
USER verdictlog
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8030 8040
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8030/healthz', timeout=4)" || exit 1
ENTRYPOINT ["verdictlog"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8030"]
