import json
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


LOCAL_DIR = Path(__file__).resolve().parent / ".local-iot"
IDENTITIES = LOCAL_DIR / "identities"
DEVICE_IDS = ("device-01", "device-02", "device-03")


def create_identity(directory):
    directory.mkdir()
    private_key = Ed25519PrivateKey.generate()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (directory / "private.pem").write_bytes(private_bytes)

    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def main():
    if IDENTITIES.exists():
        print("Identities already exist. Existing keys have been preserved.")
        return

    LOCAL_DIR.mkdir(exist_ok=True)

    # Publish the identity set only after all files have been written.
    with TemporaryDirectory(dir=LOCAL_DIR) as temp_dir:
        staged = Path(temp_dir) / "identities"
        staged.mkdir()

        gateway_public = create_identity(staged / "gateway")
        vendor_public = create_identity(staged / "vendor")
        registry = {}

        for device_id in DEVICE_IDS:
            device_dir = staged / device_id
            device_public = create_identity(device_dir)
            registry[device_id] = device_public.decode("ascii")

            (device_dir / "trusted_gateway.pem").write_bytes(gateway_public)
            (device_dir / "trusted_vendor.pem").write_bytes(vendor_public)

        registry_file = staged / "gateway" / "registry.json"
        registry_file.write_text(json.dumps(registry, indent=2), encoding="utf-8")
        staged.rename(IDENTITIES)

    print(f"Registered {len(DEVICE_IDS)} devices: {', '.join(DEVICE_IDS)}")


if __name__ == "__main__":
    main()
