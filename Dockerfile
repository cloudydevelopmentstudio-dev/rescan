FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 rescan
WORKDIR /srv
COPY pyproject.toml ./
COPY rescan ./rescan
RUN pip install --no-cache-dir .
USER rescan
EXPOSE 8000
CMD ["uvicorn", "rescan.server:app", "--host", "0.0.0.0", "--port", "8000"]
