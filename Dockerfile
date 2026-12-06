FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN uv pip install --system --no-cache . \
    && useradd --create-home --shell /bin/bash vaultuser \
    && mkdir -p /home/vaultuser/.aes-vault \
    && chown -R vaultuser:vaultuser /home/vaultuser

USER vaultuser
WORKDIR /home/vaultuser

ENTRYPOINT ["vault"]
CMD ["--help"]
