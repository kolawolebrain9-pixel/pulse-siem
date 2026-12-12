FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin pulsesiem

COPY pulse_siem/ ./pulse_siem/
COPY samples/ ./samples/
COPY requirements.txt LICENSE README.md ./

RUN mkdir -p /app/data && chown -R pulsesiem:pulsesiem /app

USER pulsesiem

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)" || exit 1

ENTRYPOINT ["python", "-m", "pulse_siem"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080", "--db", "/app/data/pulse_siem.db"]
