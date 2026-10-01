FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

# Install system utilities, security dependencies, and Chromium for Playwright
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    git \
    unzip \
    ca-certificates \
    chromium \
    libnss3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libpango-1.0-0 \
    libcairo2 \
    libasound2 \
    && rm -rf /var/lib/apt/lists/*

# Install Go ProjectDiscovery security tool binaries
ENV GOPATH=/root/go
ENV PATH=$PATH:/root/go/bin:/usr/local/go/bin

RUN curl -sSfL https://raw.githubusercontent.com/projectdiscovery/pdtm/main/cmd/pdtm/install.sh | sh && \
    /root/.pdtm/go/bin/pdtm -install subfinder,httpx,naabu,nuclei,katana,dnsx,tlsx,uncover || true

WORKDIR /app

# Install Python requirements
RUN pip install --no-cache-dir \
    fastapi \
    uvicorn \
    pydantic \
    requests \
    httpx \
    python-multipart \
    jinja2 \
    playwright \
    ollama \
    python-dotenv \
    cytoscape \
    reportlab \
    && playwright install chromium || true

COPY . /app

EXPOSE 8000

CMD ["python", "main.py", "server", "--host", "0.0.0.0", "--port", "8000"]
