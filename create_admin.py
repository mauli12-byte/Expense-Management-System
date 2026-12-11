
from werkzeug.security import generate_password_hash
from database import get_db_connection

name = "System Admin"
email = "admin@expense.com"
password = "Admin@12345"

hashed_password = generate_password_hash(password)

connection = get_db_connection()

if connection:
    cursor = connection.cursor()

    try:
        cursor.execute("""
            INSERT INTO users
            (name, email, password, role, account_status)
            VALUES (%s, %s, %s, 'admin', 'active')
        """, (name, email, hashed_password))

        connection.commit()
        print("Admin account created successfully!")

    except Exception as error:
        connection.rollback()
        print("Error:", error)

    finally:
        cursor.close()
        connection.close()
