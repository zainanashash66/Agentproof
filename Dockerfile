FROM python:3.12-slim
WORKDIR /app
COPY agentproof.py agentproof_web.py ./
RUN useradd -m app && chown -R app /app
USER app
ENV PORT=8000
EXPOSE 8000
CMD ["python", "agentproof_web.py"]
