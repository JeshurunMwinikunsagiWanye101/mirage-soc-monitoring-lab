# Mirage SOC Lab API / dashboard container (reference build; NOT built locally — Docker daemon unavailable)
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    SOC_LAB_DB_PATH=/app/data/soc_lab.db \
    SOC_LAB_CONFIG_PATH=/app/config/detections.yaml \
    SOC_LAB_DATA_DIR=/app/data/synthetic_logs \
    SOC_LAB_HOST=0.0.0.0 \
    SOC_LAB_PORT=8000

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ ./src/
COPY config/ ./config/
COPY data/ ./data/
COPY src/soc_lab/templates/ ./src/soc_lab/templates/
COPY LICENSE README.md ./

RUN useradd --create-home --uid 10001 soclab && chown -R soclab:soclab /app
USER soclab
EXPOSE 8000
CMD ["python", "-m", "soc_lab.cli", "serve"]
