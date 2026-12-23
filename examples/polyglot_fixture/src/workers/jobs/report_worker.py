import json
import pickle

import pika

from workers.jobs.render import render_report


def on_message(channel, method, properties, body):
    if properties.content_type == "application/x-python-pickle":
        job = pickle.loads(body)
    else:
        job = json.loads(body)
    render_report(job["report_id"], job.get("format", "pdf"))
    channel.basic_ack(delivery_tag=method.delivery_tag)


def main():
    connection = pika.BlockingConnection(pika.ConnectionParameters("rabbitmq"))
    channel = connection.channel()
    channel.queue_declare(queue="reports")
    channel.basic_consume(queue="reports", on_message_callback=on_message)
    channel.start_consuming()


if __name__ == "__main__":
    main()
