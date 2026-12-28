
import sqlite3

DB_NAME = "inventory.db"


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def create_database():
    conn = get_connection()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                asset_tag TEXT PRIMARY KEY,
                hardware_type TEXT,
                brand TEXT,
                model_name TEXT,
                serial_number TEXT UNIQUE,
                service_tag TEXT,
                processor TEXT,
                operating_system TEXT,
                ram TEXT,
                hard_disk_storage TEXT,
                ip_address TEXT,
                current_status TEXT,
                work_mode TEXT,
                employee_name TEXT,
                department_location TEXT,
                invoice_number TEXT,
                exchange_name TEXT
            )
        """)

        columns = [
            row[1] for row in conn.execute("PRAGMA table_info(assets)")
        ]

        if "exchange_name" not in columns:
            conn.execute(
                "ALTER TABLE assets ADD COLUMN exchange_name TEXT"
            )

        conn.commit()

    finally:
        conn.close()


def create_users_table():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


if __name__ == "__main__":
    create_database()
    print("Database created successfully!")
