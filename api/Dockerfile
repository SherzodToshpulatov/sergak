# Build konteksti — repozitoriy ildizi:
#   docker build -f api/Dockerfile -t sergak-api .
# Image'ga faqat sergak (yadro) va sergak-api o'rnatiladi; aktiv plagin
# (sergak_active) bo'lsa build `sergak-api check-image` qadamida yiqiladi.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml core/pyproject.toml
COPY sergak core/sergak
COPY api/pyproject.toml api/pyproject.toml
COPY api/sergak_api api/sergak_api
RUN pip install ./core ./api && rm -rf /build

RUN sergak-api check-image

RUN useradd --create-home --uid 10001 sergak
USER sergak
WORKDIR /home/sergak
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"
CMD ["uvicorn", "--factory", "sergak_api.app:create_app", "--host", "0.0.0.0", "--port", "8000"]
