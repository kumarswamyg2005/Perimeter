FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir -e .
COPY policies ./policies
COPY servers.example.yaml ./
EXPOSE 8080
ENTRYPOINT ["perimeter"]
CMD ["http", "--servers", "servers.example.yaml", "--host", "0.0.0.0", "--port", "8080"]
