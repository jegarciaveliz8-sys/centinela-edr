#!/usr/bin/env python3
import os
from pathlib import Path

dsn = os.getenv("CENTINELA_PG_DSN", "")
if not dsn:
    raise SystemExit("Define CENTINELA_PG_DSN antes de ejecutar este script")

import psycopg
sql = Path("server/ingest/postgres_rls.sql").read_text(encoding="utf-8")
with psycopg.connect(dsn, autocommit=True) as conn:
    conn.execute(sql)
print("Esquema PostgreSQL con RLS aplicado correctamente")
