import argparse
import hashlib
import json
import sqlite3
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


ROOT = Path(__file__).resolve().parent
LOCAL = ROOT / ".local-iot"
IDENTITIES = LOCAL / "identities"
STATE_DB = LOCAL / "secure-firmware.sqlite3"

DEVICES = ("device-01", "device-02", "device-03")
DEVICE_TYPE = "temperature-sensor-v1"
FORMAT = "iot-540-firmware-v1"
MAX_VERSION = 2**63 - 1


def manifest_bytes(manifest):
    """Produce the same signed bytes on the vendor and device sides."""
    return json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def valid_version(version):
    return type(version) is int and 1 <= version <= MAX_VERSION


def sign_release(version, firmware_path, package_path):
    if not valid_version(version):
        raise ValueError("version must be a positive 64-bit signed integer")
    if firmware_path.resolve() == package_path.resolve():
        raise ValueError("choose different paths for the firmware and signed manifest")

    image = firmware_path.read_bytes()
    manifest = {
        "format": FORMAT,
        "device_type": DEVICE_TYPE,
        "version": version,
        "size": len(image),
        "sha256": hashlib.sha256(image).hexdigest(),
    }

    key_path = IDENTITIES / "vendor" / "private.pem"
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 vendor private key")

    signature = key.sign(manifest_bytes(manifest))
    package = {"manifest": manifest, "signature": signature.hex()}
    package_path.write_text(json.dumps(package, indent=2), encoding="utf-8")
    print(f"SIGNED version {version}: {len(image)} bytes -> {package_path.name}")


def verify_release(device_id, firmware_path, package_path):
    package = json.loads(package_path.read_text(encoding="utf-8"))
    manifest = package["manifest"]
    if not isinstance(manifest, dict):
        raise ValueError("invalid firmware manifest")

    key_path = IDENTITIES / device_id / "trusted_vendor.pem"
    key = serialization.load_pem_public_key(key_path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("expected an Ed25519 trusted vendor public key")

    key.verify(bytes.fromhex(package["signature"]), manifest_bytes(manifest))

    if manifest["format"] != FORMAT:
        raise ValueError("unsupported manifest format")
    if manifest["device_type"] != DEVICE_TYPE:
        raise ValueError("firmware targets a different device type")

    version = manifest["version"]
    if not valid_version(version):
        raise ValueError("invalid firmware version")

    image = firmware_path.read_bytes()
    if type(manifest["size"]) is not int or len(image) != manifest["size"]:
        raise ValueError("firmware size mismatch")
    if hashlib.sha256(image).hexdigest() != manifest["sha256"]:
        raise ValueError("firmware SHA-256 mismatch")

    return version, image


def open_state():
    LOCAL.mkdir(exist_ok=True)
    db = sqlite3.connect(STATE_DB)
    db.execute("""
        CREATE TABLE IF NOT EXISTS installed (
            device_id TEXT PRIMARY KEY,
            version INTEGER NOT NULL,
            image BLOB NOT NULL
        )
    """)
    return db


def install_release(device_id, firmware_path, package_path):
    version, image = verify_release(device_id, firmware_path, package_path)

    db = open_state()
    try:
        with db:
            # Serialize competing installs before checking the current version.
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT version FROM installed WHERE device_id = ?", (device_id,)
            ).fetchone()
            current = row[0] if row else 0
            if version <= current:
                raise ValueError(
                    f"version {version} must be higher than installed version {current}"
                )

            # Store exactly the bytes verified above, together with their version.
            db.execute(
                """
                INSERT INTO installed (device_id, version, image) VALUES (?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    version = excluded.version,
                    image = excluded.image
                """,
                (device_id, version, image),
            )
    finally:
        db.close()

    print(f"INSTALLED {device_id}: verified version {version} ({len(image)} bytes)")


def status(device_id):
    db = open_state()
    try:
        row = db.execute(
            "SELECT version, length(image) FROM installed WHERE device_id = ?",
            (device_id,),
        ).fetchone()
    finally:
        db.close()

    if row is None:
        print(f"{device_id}: no verified firmware installed")
    else:
        print(f"{device_id}: installed version {row[0]} ({row[1]} bytes)")


def main():
    parser = argparse.ArgumentParser(description="Signed IoT firmware simulator")
    commands = parser.add_subparsers(dest="command", required=True)

    sign = commands.add_parser("sign")
    sign.add_argument("version", type=int)
    sign.add_argument("firmware", type=Path)
    sign.add_argument("package", type=Path)

    install = commands.add_parser("install")
    install.add_argument("device_id", choices=DEVICES)
    install.add_argument("firmware", type=Path)
    install.add_argument("package", type=Path)

    show = commands.add_parser("status")
    show.add_argument("device_id", choices=DEVICES)

    args = parser.parse_args()
    if args.command == "sign":
        sign_release(args.version, args.firmware, args.package)
    elif args.command == "install":
        install_release(args.device_id, args.firmware, args.package)
    else:
        status(args.device_id)


if __name__ == "__main__":
    try:
        main()
    except InvalidSignature:
        raise SystemExit("REJECTED: vendor signature verification failed")
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        raise SystemExit(f"FAILED: {error}")
