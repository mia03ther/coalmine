FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY coalmine ./coalmine
COPY neurons ./neurons
COPY demo ./demo
COPY scripts ./scripts

RUN pip install --no-cache-dir -e ".[bittensor]"

EXPOSE 8000
CMD ["uvicorn", "demo.app:app", "--host", "0.0.0.0", "--port", "8000"]
