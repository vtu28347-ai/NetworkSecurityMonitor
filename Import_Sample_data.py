
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DB_PATH = BASE_DIR / "users.db"
SQL_PATH = BASE_DIR / "300_SampleDB.sql"

if not DB_PATH.exists():
    raise FileNotFoundError("users.db not found!")

if not SQL_PATH.exists():
    raise FileNotFoundError("300_SampleDB.sql not found!")

conn = sqlite3.connect(DB_PATH)

try:
    cursor = conn.cursor()

    # Check whether scan_history already exists
    cursor.execute("""
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
        AND name = 'scan_history'
    """)

    table = cursor.fetchone()

    if table:
        cursor.execute("SELECT COUNT(*) FROM scan_history")
        count = cursor.fetchone()[0]

        if count > 0:
            print(f"Import skipped. Existing records: {count}")
        else:
            sql_script = SQL_PATH.read_text(encoding="utf-8")

            conn.executescript(
                "BEGIN;\n" + sql_script + "\nCOMMIT;"
            )

            print("Sample data imported successfully!")

    else:
        sql_script = SQL_PATH.read_text(encoding="utf-8")

        conn.executescript(
            "BEGIN;\n" + sql_script + "\nCOMMIT;"
        )

        print("Sample data imported successfully!")

    # Verify imported records
    cursor.execute("SELECT COUNT(*) FROM scan_history")
    total = cursor.fetchone()[0]

    print("Total scan_history records:", total)

except Exception as error:
    conn.rollback()
    print("Import failed:", error)

finally:
    conn.close()
