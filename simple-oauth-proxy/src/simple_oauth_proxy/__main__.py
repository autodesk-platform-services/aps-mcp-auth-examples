from .config import config
from .server import build_app


def main() -> None:
    mcp = build_app()
    mcp.run(
        transport="http",
        host="0.0.0.0",
        port=config.port,
        allowed_hosts=config.allowed_hosts,
        allowed_origins=config.allowed_origins,
        show_banner=False,
    )


if __name__ == "__main__":
    main()
