import argparse

MAX_PSK_KEY_BYTES = 32


def port_number(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def psk_key(value: str) -> str:
    if not value:
        raise argparse.ArgumentTypeError("PSK key must not be empty")
    if len(value.encode("utf-8")) > MAX_PSK_KEY_BYTES:
        raise argparse.ArgumentTypeError(
            f"PSK key must be at most {MAX_PSK_KEY_BYTES} bytes (UTF-8)"
        )
    return value
