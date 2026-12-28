FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN printf '%s\n' 'Acquire::Retries "3";' 'Acquire::http::Timeout "20";' > /etc/apt/apt.conf.d/80-drill \
    && apt-get update && apt-get install -y --no-install-recommends age sqlite3 openssl \
    && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /tmp
USER 10001:10001
COPY tests /tmp/tests
COPY --chmod=755 1.5.0/kfik /tmp/1.5.0/kfik
COPY --chmod=755 1.5.2/kfik /tmp/1.5.2/kfik
