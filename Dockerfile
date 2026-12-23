# Sergak API image (API va arq worker uchun bitta image). Build konteksti — repozitoriy ildizi:
#   docker build -t sergak-api .
# Heroku (heroku.yml) shu faylni ishlatadi va build argumentlari bilan
# SERGAK_API_RESEARCH_IMPORT=false, SERGAK_API_REQUIRE_TLS=true, SERGAK_API_WORKER_MAX_JOBS=2
# ni image'ga yozadi.
# Image'ga faqat sergak (yadro) va sergak-api o'rnatiladi; aktiv plagin
# (sergak_active) bo'lsa build `sergak-api check-image` qadamida yiqiladi.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml core/pyproject.toml
COPY LICENSE core/LICENSE
COPY NOTICE core/NOTICE
COPY sergak core/sergak
COPY api/pyproject.toml api/pyproject.toml
COPY api/LICENSE api/LICENSE
COPY api/NOTICE api/NOTICE
COPY api/sergak_api api/sergak_api
RUN pip install ./core ./api && rm -rf /build

RUN sergak-api check-image

# Muhitga xos standartlar (runtime'da config var bilan ham o'zgartiriladi).
ARG SERGAK_API_RESEARCH_IMPORT=true
ARG SERGAK_API_REQUIRE_TLS=false
ARG SERGAK_API_WORKER_MAX_JOBS=4
ENV SERGAK_API_RESEARCH_IMPORT=${SERGAK_API_RESEARCH_IMPORT} \
    SERGAK_API_REQUIRE_TLS=${SERGAK_API_REQUIRE_TLS} \
    SERGAK_API_WORKER_MAX_JOBS=${SERGAK_API_WORKER_MAX_JOBS}

RUN useradd --create-home --uid 10001 sergak
USER sergak
WORKDIR /home/sergak
EXPOSE 8000
# PORT — Heroku beradi; lokal — 8000.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('PORT', '8000'), timeout=4)"
# X-Forwarded-For'ni uvicorn emas, ilova o'zi o'qiydi (SERGAK_API_TRUST_PROXY, oxirgi qiymat);
# Server header'i yuborilmaydi (versiya oshkor qilinmaydi).
CMD ["sh", "-c", "exec uvicorn --factory sergak_api.app:create_app --host 0.0.0.0 --port ${PORT:-8000} --no-proxy-headers --no-server-header"]
