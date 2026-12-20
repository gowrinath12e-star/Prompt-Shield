
import sqlite3
import datetime

DB = "firewall_logs.db"


def init_db():

    conn = sqlite3.connect(DB)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            user_id TEXT,
            prompt TEXT,
            intent TEXT,
            risk_score INTEGER,
            decision TEXT,
            reasons TEXT,
            output_redacted INTEGER
        )
    """)

    conn.commit()
    conn.close()


def save_log(user_id, prompt, result, was_redacted=False):

    conn = sqlite3.connect(DB)

    conn.execute("""
        INSERT INTO logs (
            timestamp,
            user_id,
            prompt,
            intent,
            risk_score,
            decision,
            reasons,
            output_redacted
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        user_id,
        prompt[:500],
        result["intent"],
        result["score"],
        result["decision"],
        ", ".join(result["reasons"]),
        int(was_redacted)
    ))

    conn.commit()
    conn.close()


def get_logs(limit=100):

    import pandas as pd

    conn = sqlite3.connect(DB)

    df = pd.read_sql_query(
        "SELECT * FROM logs ORDER BY id DESC LIMIT ?",
        conn,
        params=(limit,)
    )

    conn.close()

    return df


if __name__ == "__main__":

    init_db()

    print("PromptShield database initialized successfully!")

    logs = get_logs()

    print("\nDatabase logs:")
    print(logs)
