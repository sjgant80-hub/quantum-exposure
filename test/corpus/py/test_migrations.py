import sqlite3

import pytest

from app.migrate import apply_all


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    apply_all(conn)
    yield conn
    conn.close()


def tables(conn):
    return {r[0] for r in conn.execute("select name from sqlite_master where type='table'")}


def test_rsa_keys_table_dropped(db):
    assert "rsa_keys" not in tables(db)


def test_sha1_column_renamed(db):
    cols = [r[1] for r in db.execute("pragma table_info(uploads)")]
    assert "legacy_digest" in cols and "sha1" not in cols
