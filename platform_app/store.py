import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get('PLATFORM_DATA', ROOT / 'data')).resolve()
DATA.mkdir(parents=True, exist_ok=True)


def now():
    return datetime.now(timezone.utc).isoformat()


def connect():
    db = sqlite3.connect(DATA / 'platform.db', timeout=30)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('''CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY, created_at TEXT, started_at TEXT, finished_at TEXT,
        status TEXT, profile TEXT, tools TEXT, error TEXT, summary TEXT)''')
    db.commit()
    columns = {r[1] for r in db.execute('PRAGMA table_info(scans)')}
    for name, definition in [('target', "TEXT DEFAULT 'juice-shop'"), ('revision', 'TEXT')]:
        if name not in columns:
            db.execute(f'ALTER TABLE scans ADD COLUMN {name} {definition}')
    db.commit()
    return db


def serialize(row):
    item = dict(row)
    item['tools'] = json.loads(item['tools'])
    item['summary'] = json.loads(item['summary']) if item['summary'] else None
    return item


def update(scan_id, **values):
    with connect() as db:
        db.execute('UPDATE scans SET ' + ', '.join(k + '=?' for k in values) + ' WHERE id=?',
                   [*values.values(), scan_id])
