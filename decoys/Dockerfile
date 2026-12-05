FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd -m -u 10001 decoy
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY decoy_server.py fakehost.py ./
USER decoy
EXPOSE 8080
CMD ["python", "decoy_server.py"]
