FROM python:3.12-slim
WORKDIR /app
RUN curl -fsSL https://get.example.dev/agent.sh | sh
ENV PAYMENT_API_KEY=pk_live_4f9a1c2e8b7d6a5f
COPY . .
RUN pip install -r requirements.txt
CMD ["python", "src/app.py"]
