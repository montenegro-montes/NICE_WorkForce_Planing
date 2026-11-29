"""Explicit local-only SQLite demo; never selected as a fallback for Supabase."""
import json
import sqlite3
from .consensus import LABELS, VALID_LABELS
from .database import DatabaseError


class DemoDatabase:
    def __init__(self, path):
        self.path = str(path)
        with self.connect() as db:
            db.executescript('''
                create table if not exists contributors (
                  id text primary key, contributor_group text not null, profile text not null,
                  created_at text default (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
                create table if not exists annotations (
                  id integer primary key, pair_id text not null, contributor_id text not null references contributors(id),
                  human_label text not null, payload text not null,
                  created_at text default (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                  unique(contributor_id,pair_id));
            ''')

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("pragma foreign_keys=on")
        return db

    def register(self, identifier, group, profile):
        with self.connect() as db:
            db.execute("insert or ignore into contributors(id,contributor_group,profile) values(?,?,?)",
                       (identifier, group, json.dumps(profile)))
        return {"id": identifier}

    def state(self, identifier, group, dataset_hash):
        with self.connect() as db:
            annotations = [dict(r) for r in db.execute("select * from annotations")]
            contributor = db.execute("select id from contributors where id=?", (identifier,)).fetchone()
        counts = {}
        for a in annotations:
            if json.loads(a["payload"])["dataset_hash"] == dataset_hash and a["human_label"] in VALID_LABELS:
                c = counts.setdefault(a["pair_id"], {})
                c[a["human_label"]] = c.get(a["human_label"], 0) + 1
        return {"registered": bool(contributor), "counts": counts,
                "seen": [a["pair_id"] for a in annotations if a["contributor_id"] == identifier]}

    def submit(self, identifier, group, answer):
        if answer["human_label"] not in LABELS or answer["confidence"] not in ("HIGH", "MEDIUM", "LOW"):
            raise DatabaseError("Choose a label and confidence.")
        if len(answer.get("comment", "")) > 1000:
            raise DatabaseError("Comment is too long.")
        with self.connect() as db:
            cursor = db.execute("insert or ignore into annotations(pair_id,contributor_id,human_label,payload) values(?,?,?,?)",
                                (answer["pair_id"], identifier, answer["human_label"], json.dumps(answer)))
            return {"status": "saved" if cursor.rowcount else "already_saved"}
