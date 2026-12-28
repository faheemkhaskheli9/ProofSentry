FROM python:3.12.13-slim-bookworm AS app
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && install -d -o 65532 -g 65532 -m 700 /quarantine
COPY services ./services
COPY packages ./packages
USER 65532:65532
CMD ["uvicorn", "services.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]

# Only the picture worker carries the character recognition program.
FROM app AS media
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng tesseract-ocr-urd \
    && rm -rf /var/lib/apt/lists/*
USER 65532:65532
CMD ["python", "-m", "services.workers.runner", "media"]
