FROM python:3.12-slim
WORKDIR /srv/app
COPY src/ /srv/app/
RUN pip install --no-cache-dir flask requests jinja2 pika psycopg2-binary pyyaml
EXPOSE 5000
CMD ["flask", "--app", "admin.app", "run", "--host", "0.0.0.0"]
