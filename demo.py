#!/usr/bin/env python3
"""Load audit data and serve the local viewer."""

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
    parser.add_argument(
        "--sample-data",
        default=str(ROOT / "sample_data"),
        help="CloudTrail and Config files or folders to load",
    )
    parser.add_argument(
        "--data",
        action="append",
        default=[],
        help="Additional CloudTrail or Config file or folder to import",
    )
    parser.add_argument("--include-read-only", action="store_true")
    parser.add_argument("--no-serve", action="store_true")
    parser.add_argument(
        "--aws-query-url",
        default="",
        help="IAM-authenticated query function URL of a deployed stack",
    )
    parser.add_argument("--aws-region", default="", help="Region of the query function URL")
    args = parser.parse_args()

    if args.aws_query_url:
        server = serve(
            None,
            args.host,
            args.port,
            aws_query_url=args.aws_query_url,
            aws_region=args.aws_region,
        )
        print(f"Viewer: http://{args.host}:{args.port}/")
        print("Source: deployed stack, read-only, signed with local AWS credentials")
        if args.no_serve:
            server.server_close()
            return
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped")
        finally:
            server.server_close()
        return

    db_path = Path(args.db)
    if db_path.exists():
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    store = SqliteStore(db_path)
    sources = [args.sample_data, *args.data]
    for source in sources:
        counts = ingest_path(store, source, include_read_only=args.include_read_only)
        print(f"Ingest {source}:", counts)
    replay = ingest_path(
        store, args.sample_data, include_read_only=args.include_read_only
    )
    stats = summary(store)
    print("Replay:", replay)
    print("Graph:", stats)

    if args.no_serve:
        store.close()
        return

    server = serve(
        store,
        args.host,
        args.port,
        include_read_only=args.include_read_only,
    )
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
