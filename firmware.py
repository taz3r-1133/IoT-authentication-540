import argparse
import base64
import json
from pathlib import Path


STATE_DIR = Path(__file__).resolve().parent / "device_state"
DEVICES = ("device-01", "device-02", "device-03")


def main():
    parser = argparse.ArgumentParser(description="Simulate a firmware installation.")
    commands = parser.add_subparsers(dest="command", required=True)

    install = commands.add_parser("install", help="Install a sample firmware file")
    install.add_argument("device_id", choices=DEVICES)
    install.add_argument("version", type=int)
    install.add_argument("file", type=Path)

    status = commands.add_parser("status", help="Show the installed version")
    status.add_argument("device_id", choices=DEVICES)

    args = parser.parse_args()
    state_file = STATE_DIR / f"{args.device_id}.json"

    if args.command == "status":
        if not state_file.exists():
            print(f"{args.device_id}: no firmware installed")
            return
        state = json.loads(state_file.read_text(encoding="utf-8"))
        print(f"{args.device_id}: installed version {state['version']}")
        return

    firmware = args.file.read_bytes()
    state = {
        "version": args.version,
        "firmware_base64": base64.b64encode(firmware).decode("ascii"),
    }

    STATE_DIR.mkdir(exist_ok=True)
    temporary_file = state_file.with_suffix(".tmp")
    temporary_file.write_text(json.dumps(state), encoding="utf-8")
    temporary_file.replace(state_file)
    print(f"{args.device_id}: installed version {args.version} ({len(firmware)} bytes)")


if __name__ == "__main__":
    main()
