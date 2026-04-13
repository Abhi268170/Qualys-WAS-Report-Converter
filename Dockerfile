FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential && \
    rm -rf /var/lib/apt/lists/*

# Install Python dependencies first (better layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy all application files
# .dockerignore controls what gets excluded
COPY . .

# Create directories for uploads/outputs
RUN mkdir -p uploads outputs && \
    chmod 777 uploads outputs

# Non-root user
RUN useradd -m appuser
USER appuser

EXPOSE 5000

ENV FLASK_DEBUG=false
ENV PORT=5000

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--timeout", "120", "app:app"]
