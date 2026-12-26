FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py ./
EXPOSE 9001
ENV HOST=0.0.0.0
ENV PORT=9001
CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "9001"]
