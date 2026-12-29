#!/usr/bin/env python3
"""Load synthetic sample data and serve the audit graph viewer."""

from __future__ import annotations

import argparse
from pathlib import Path

from audit_graph.demo_server import serve
from audit_graph.ingest import ingest_path
from audit_graph.query import summary
from audit_graph.store import SqliteStore

ROOT = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local audit graph demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default=str(ROOT / ".demo" / "audit-graph.sqlite"))
    parser.add_argument("--sample-data", default=str(ROOT / "sample_data"))
    parser.add_argument("--include-read-only", action="store_true")
    parser.add_argument("--no-serve", action="store_true")
    args = parser.parse_args()

    db_path = Path(args.db)
    if db_path.exists():
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    store = SqliteStore(db_path)
    counts = ingest_path(
        store, args.sample_data, include_read_only=args.include_read_only
    )
    # Replay the same tree to prove ingestion is idempotent.
    replay = ingest_path(
        store, args.sample_data, include_read_only=args.include_read_only
    )
    stats = summary(store)
    print("Ingest:", counts)
    print("Replay:", replay)
    print("Graph:", stats)

    if args.no_serve:
        store.close()
        return

    server = serve(store, args.host, args.port)
    print(f"Viewer: http://{args.host}:{args.port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped")
    finally:
        server.server_close()
        store.close()


if __name__ == "__main__":
    main()
