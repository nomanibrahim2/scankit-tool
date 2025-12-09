FROM python:3.11-slim

WORKDIR /app

# Install system dependencies if needed (e.g. nmap if we supported it optionally, but keeping slim for now)
# RUN apt-get update && apt-get install -y nmap && rm -rf /var/lib/apt/lists/*

# Install poetry
RUN pip install poetry

# Copy project files
COPY pyproject.toml poetry.lock* ./
COPY README.md ./

# Install dependencies
# We use --no-root first to just install dependencies
RUN poetry config virtualenvs.create false \
    && poetry install --no-interaction --no-ansi --no-root

# Copy source code
COPY scankit/ scankit/

# Install the package itself
RUN poetry install --no-interaction --no-ansi

ENTRYPOINT ["python", "-m", "scankit"]
CMD ["--help"]
