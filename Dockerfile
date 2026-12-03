# virelia masking MCP proxy. stdio is the MCP protocol channel, so run with -i:
#   docker run -i --rm -v ~/.virelia:/config virelia \
#     proxy --config /config/upstreams.json --policy ngo-default
# Hosted (remote connector) mode — see docs/hosted-proxy.md:
#   docker run --rm -p 8000:8000 -e VIRELIA_AUTH=... -e VIRELIA_UPSTREAMS=... virelia \
#     proxy --transport http --host 0.0.0.0 --policy ngo-default
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
COPY examples/demo_upstream.py examples/
RUN uv pip install --system --no-cache '.[proxy]'

RUN useradd --create-home virelia
USER virelia

EXPOSE 8000
ENTRYPOINT ["virelia"]
CMD ["version"]
