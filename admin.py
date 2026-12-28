
import getpass
import sqlite3

from werkzeug.security import generate_password_hash
from data_base.data_base_tables import create_database, create_users_table, get_connection


def create_admin():

    create_database()
    create_users_table()

    print("\n===== CREATE FIRST ADMIN ACCOUNT =====\n")

    username = input("Enter Admin Username: ").strip()

    if len(username) < 3:
        print("Username must contain at least 3 characters.")
        return

    password = getpass.getpass("Enter Admin Password: ")
    confirm_password = getpass.getpass("Confirm Admin Password: ")

    if len(password) < 6:
        print("Password must contain at least 12 characters.")
        return

    if password != confirm_password:
        print("Passwords do not match.")
        return

    conn = get_connection()

    try:
        existing_user = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if existing_user:
            print("This username already exists.")
            return

        password_hash = generate_password_hash(password)

        conn.execute("""
            INSERT INTO users (username, password_hash, role, is_active)
            VALUES (?, ?, 'admin', 1)
        """, (username, password_hash))

        conn.commit()

        print("\nAdmin account created successfully!")
        print("Username:", username)
        print("Role: Admin")

    except sqlite3.Error as error:
        print("Database error:", error)

    finally:
        conn.close()


# if __name__ == "__main__":
#     create_admin()
