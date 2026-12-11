FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONMALLOC=malloc

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
RUN useradd -m -u 1000 appuser && mkdir -p /app/data && chown -R appuser:appuser /app

USER appuser
EXPOSE 8080

CMD ["python", "app.py"]