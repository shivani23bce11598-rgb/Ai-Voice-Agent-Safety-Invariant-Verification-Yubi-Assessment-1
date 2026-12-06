FROM python:3.12.3-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY . .
# Invariant tests gate the image: a failing invariant fails the build.
RUN python -m pytest -q
CMD ["python", "-m", "voiceaudit", "demo"]
