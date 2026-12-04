"""Container entrypoint: `python -m payments_ledger`."""

from __future__ import annotations

import uvicorn

from payments_ledger.config import get_settings
from payments_ledger.main import create_app


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        server_header=False,
        date_header=False,
        proxy_headers=True,
        forwarded_allow_ips="*",
        access_log=True,
    )


if __name__ == "__main__":
    main()
