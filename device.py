import argparse
import json
import socket


HOST = "127.0.0.1"
PORT = 5400


def main():
    parser = argparse.ArgumentParser(description="Send one sensor reading.")
    parser.add_argument("device_id", help="Example: device-01")
    parser.add_argument("temperature_c", type=float, help="Temperature in Celsius")
    args = parser.parse_args()

    reading = {
        "device_id": args.device_id,
        "temperature_c": args.temperature_c,
    }
    message = (json.dumps(reading) + "\n").encode("utf-8")

    try:
        with socket.create_connection((HOST, PORT), timeout=5) as connection:
            connection.sendall(message)
            with connection.makefile("rb") as reply:
                response = reply.readline().decode("utf-8").strip()
    except OSError as error:
        raise SystemExit(f"Could not exchange a reading with the gateway: {error}")

    if response != "OK":
        raise SystemExit(f"Reading was not acknowledged: {response!r}")
    print(f"Gateway accepted the reading from {args.device_id}.")


if __name__ == "__main__":
    main()
