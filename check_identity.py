import argparse
import json
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization


IDENTITIES = Path(__file__).resolve().parent / ".local-iot" / "identities"


def main():
    parser = argparse.ArgumentParser(description="Check a provisioned device identity.")
    parser.add_argument("device_id", choices=("device-01", "device-02", "device-03"))
    device_id = parser.parse_args().device_id

    # Gateway side: look up the public key registered for this device.
    registry_path = IDENTITIES / "gateway" / "registry.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    public_key = serialization.load_pem_public_key(
        registry[device_id].encode("ascii")
    )
    challenge = secrets.token_bytes(32)

    # Device side: sign the challenge using the device's private key.
    private_path = IDENTITIES / device_id / "private.pem"
    private_key = serialization.load_pem_private_key(
        private_path.read_bytes(), password=None
    )
    signature = private_key.sign(challenge)

    # Gateway side: verify the signature against the original challenge.
    try:
        public_key.verify(signature, challenge)
    except InvalidSignature:
        raise SystemExit(f"FAIL: signature did not match the registry entry for {device_id}")

    print(f"PASS: registry key verified the signature from {device_id}")


if __name__ == "__main__":
    main()
