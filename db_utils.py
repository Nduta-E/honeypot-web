import mysql.connector
from datetime import datetime

db = mysql.connector.connect(
    host="localhost",
    user="root",
    password="password",
    database="web_honeypot"
)
cursor = db.cursor(dictionary=True)

def save_packet_to_db(src, dst, ttl, flagged=0, reason=""):
    cursor.execute(
        """
        INSERT INTO captured_traffic (src_ip, dst_ip, ttl, flagged, reason, created_at)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (src, dst, ttl, flagged, reason, datetime.now())
    )
    db.commit()
