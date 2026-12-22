FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app/src

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --system --no-create-home nusa && chown -R nusa:nusa /app
USER nusa

EXPOSE 8000

CMD ["python", "src/auditor.py"]
