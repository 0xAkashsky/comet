import os

import psycopg2


def rotate():
    conn = psycopg2.connect(os.environ["EXPORTS_DSN"])
    with conn, conn.cursor() as cur:
        cur.execute("SELECT tenant_id, export_name FROM exports WHERE created_at < now() - interval '30 days'")
        for tenant_id, export_name in cur.fetchall():
            os.system("gzip -f /srv/exports/%s/%s" % (tenant_id, export_name))


if __name__ == "__main__":
    rotate()
