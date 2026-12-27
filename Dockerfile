FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --root-user-action=ignore -r requirements.txt
COPY llunchat.py .
RUN useradd --uid 10001 bot && install -d -o bot -m 700 /data
USER bot
ENV DB_PATH=/data/llunchat.db PYTHONUNBUFFERED=1
VOLUME /data
CMD ["python", "llunchat.py"]
