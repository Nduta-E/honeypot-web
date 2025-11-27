import mysql.connector

try:
    db = mysql.connector.connect(
        host="localhost",
        user="root",
        password="password",
        database="web_honeypot"
    )
    print("Connected successfully!")
except mysql.connector.Error as err:
    print("Error:", err)
