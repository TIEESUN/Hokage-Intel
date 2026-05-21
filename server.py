#!/usr/bin/env python3
"""
Hokage Intel — entrypoint.

Single command start:  python server.py
"""
import os
import sys
import uvicorn


def main() -> None:
    host = os.environ.get("HOKAGE_HOST", "127.0.0.1")
    port = int(os.environ.get("HOKAGE_PORT", "8080"))
    reload = os.environ.get("HOKAGE_RELOAD", "0") == "1"

    if host not in ("127.0.0.1", "localhost", "0.0.0.0"):
        print(
            f"[!] Refusing to bind to {host}. "
            "Hokage Intel is designed for local use only.",
            file=sys.stderr,
        )
        sys.exit(1)

    uvicorn.run(
        "hokage_intel.app:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
        access_log=False,
    )


if __name__ == "__main__":
    main()
