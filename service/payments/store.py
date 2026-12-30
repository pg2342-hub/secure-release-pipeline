"""Payments kept in SQLite, so the service needs no outside database."""

import sqlite3
import threading


class Store:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.db.execute(
            """CREATE TABLE payments (
                id TEXT PRIMARY KEY,
                customer TEXT NOT NULL,
                from_account TEXT NOT NULL,
                to_account TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                reference TEXT NOT NULL,
                request_key TEXT NOT NULL,
                UNIQUE (customer, request_key)
            )"""
        )

    def add(self, payment):
        """Save a payment. The same request key returns the first payment again."""
        with self.lock:
            self.db.execute(
                "INSERT OR IGNORE INTO payments VALUES (:id, :customer, "
                ":from_account, :to_account, :amount_cents, :reference, :request_key)",
                payment,
            )
            row = self.db.execute(
                "SELECT * FROM payments WHERE customer = ? AND request_key = ?",
                (payment["customer"], payment["request_key"]),
            ).fetchone()
        return dict(row)

    def sent_total(self, customer):
        with self.lock:
            row = self.db.execute(
                "SELECT COALESCE(SUM(amount_cents), 0) FROM payments "
                "WHERE customer = ?",
                (customer,),
            ).fetchone()
        return row[0]

    def get(self, customer, payment_id):
        with self.lock:
            row = self.db.execute(
                "SELECT * FROM payments WHERE customer = ? AND id = ?",
                (customer, payment_id),
            ).fetchone()
        return dict(row) if row else None

    def search(self, customer, reference):
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM payments WHERE customer = ? AND instr(reference, ?) > 0",
                (customer, reference),
            ).fetchall()
        return [dict(r) for r in rows]
