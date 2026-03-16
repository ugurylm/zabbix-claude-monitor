FROM python:3.11-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY monitor.py .
RUN mkdir -p /app/data
CMD ["python", "-u", "monitor.py"]
