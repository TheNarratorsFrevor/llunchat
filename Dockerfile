FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --root-user-action=ignore -r requirements.txt
COPY llunchat.py ledger.py nodeclient.py keynode.py oprf.py chain.py web.py explorer.py explorer.html ./
RUN useradd --uid 10001 bot && install -d -o bot -m 700 /data
USER bot
ENV DB_PATH=/data/llunchat.db NODE_PATH=/data/node.key PYTHONUNBUFFERED=1
VOLUME /data
# The same image runs the key node with: python keynode.py
CMD ["python", "llunchat.py"]
