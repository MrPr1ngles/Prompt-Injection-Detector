FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN adduser --disabled-password --gecos "" piduser && chown -R piduser /app
USER piduser
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8003"]
