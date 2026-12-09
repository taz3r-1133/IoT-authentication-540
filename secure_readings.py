import argparse
import json
import secrets
import socket
import math
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)


ADDRESS = ("127.0.0.1", 5401)
IDENTITIES = Path(__file__).resolve().parent / ".local-iot" / "identities"
MAX_LINE = 4096


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def send(stream, value):
    stream.write(encode(value) + b"\n")
    stream.flush()


def receive(stream):
    line = stream.readline(MAX_LINE + 1)
    if len(line) > MAX_LINE or not line.endswith(b"\n"):
        raise ValueError("missing or oversized handshake message")
    message = json.loads(line)
    if not isinstance(message, dict):
        raise ValueError("expected a JSON object")
    return message


def read_private(directory):
    data = (directory / "private.pem").read_bytes()
    return serialization.load_pem_private_key(data, password=None)


def public_hex(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    ).hex()


def signed_data(role, device_id, device_public, gateway_public, challenge):
    # Both sides must sign exactly the same fields in exactly the same encoding.
    return encode([
        "iot-540-handshake-v1", role, device_id,
        device_public, gateway_public, challenge,
    ])

def session_channel(shared_secret, fields, direction):
    # Bind the keys to this handshake and to one direction of travel.
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=36,
        salt=bytes.fromhex(fields[3]),  # Fresh gateway challenge
        info=encode(["iot-540-record-v1", direction, *fields]),
    ).derive(shared_secret)
    return AESGCM(material[:32]), material[32:]


def record_parameters(prefix, device_id, direction, counter):
    if type(counter) is not int or not 1 <= counter < 2**64:
        raise ValueError("invalid record counter")
    nonce = prefix + counter.to_bytes(8, "big")
    header = encode(["iot-540-record-v1", device_id, direction, counter])
    return nonce, header


def send_record(stream, channel, device_id, direction, counter, payload):
    cipher, prefix = channel
    nonce, header = record_parameters(prefix, device_id, direction, counter)
    ciphertext = cipher.encrypt(nonce, encode(payload), header)
    send(stream, {"counter": counter, "ciphertext": ciphertext.hex()})


def receive_record(stream, channel, device_id, direction, expected_counter):
    packet = receive(stream)
    counter = packet["counter"]
    cipher, prefix = channel
    nonce, header = record_parameters(prefix, device_id, direction, counter)
    if counter != expected_counter:
        raise ValueError("unexpected record counter")
    plaintext = cipher.decrypt(nonce, bytes.fromhex(packet["ciphertext"]), header)
    payload = json.loads(plaintext)
    if not isinstance(payload, dict):
        raise ValueError("invalid record payload")
    return payload


def accept_readings(stream, secret, fields):
    device_id = fields[0]
    incoming = session_channel(secret, fields, "reading")
    outgoing = session_channel(secret, fields, "receipt")
    counter = 1

    while True:
        reading = receive_record(stream, incoming, device_id, "reading", counter)
        temperature = reading["temperature_c"]
        final = reading["final"]
        if type(temperature) is not float or not math.isfinite(temperature):
            raise ValueError("invalid temperature")
        if type(final) is not bool:
            raise ValueError("invalid final flag")

        print(f"ACCEPTED {device_id} #{counter}: {temperature} °C", flush=True)
        send_record(stream, outgoing, device_id, "receipt", counter, {"ok": True})
        if final:
            return
        counter += 1


def submit_readings(stream, secret, fields, temperatures):
    device_id = fields[0]
    outgoing = session_channel(secret, fields, "reading")
    incoming = session_channel(secret, fields, "receipt")

    for counter, temperature in enumerate(temperatures, start=1):
        payload = {
            "temperature_c": temperature,
            "final": counter == len(temperatures),
        }
        send_record(stream, outgoing, device_id, "reading", counter, payload)
        receipt = receive_record(stream, incoming, device_id, "receipt", counter)
        if receipt.get("ok") is not True:
            raise ValueError("gateway did not accept reading")
        print(f"CONFIRMED {device_id} #{counter}: {temperature} °C")

def gateway_handshake(stream, registry, gateway_identity):
    hello = receive(stream)
    device_id = hello["device_id"]
    if not isinstance(device_id, str) or device_id not in registry:
        raise ValueError("unregistered device ID")

    device_public = hello["public"]
    peer_key = X25519PublicKey.from_public_bytes(bytes.fromhex(device_public))
    ephemeral = X25519PrivateKey.generate()
    gateway_public = public_hex(ephemeral)
    challenge = secrets.token_hex(32)
    fields = (device_id, device_public, gateway_public, challenge)

    send(stream, {
        "public": gateway_public,
        "challenge": challenge,
        "signature": gateway_identity.sign(signed_data("gateway", *fields)).hex(),
    })

    reply = receive(stream)
    device_identity = serialization.load_pem_public_key(
        registry[device_id].encode("ascii")
    )
    device_identity.verify(
        bytes.fromhex(reply["signature"]), signed_data("device", *fields)
    )
    shared_secret = ephemeral.exchange(peer_key)
    send(stream, {"status": "accepted"})
    print(f"PASS: verified {device_id}", flush=True)
    accept_readings(stream, shared_secret, fields)


def run_gateway():
    directory = IDENTITIES / "gateway"
    registry = json.loads((directory / "registry.json").read_text(encoding="utf-8"))
    identity = read_private(directory)

    with socket.create_server(ADDRESS) as server:
        print("Handshake gateway listening on 127.0.0.1:5401", flush=True)
        while True:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(5)
                try:
                    with connection.makefile("rwb") as stream:
                        gateway_handshake(stream, registry, identity)
                except (InvalidSignature, ValueError, KeyError, TypeError, OSError) as err:
                    print(f"Handshake rejected: {type(err).__name__}", flush=True)
                except (InvalidSignature, InvalidTag, ValueError, KeyError, TypeError, OSError) as err:
                    print(f"Connection rejected: {type(err).__name__}", flush=True)


def run_device(device_id, temperatures):
    directory = IDENTITIES / device_id
    identity = read_private(directory)
    gateway_identity = serialization.load_pem_public_key(
        (directory / "trusted_gateway.pem").read_bytes()
    )
    ephemeral = X25519PrivateKey.generate()
    device_public = public_hex(ephemeral)

    with socket.create_connection(ADDRESS, timeout=5) as connection:
        with connection.makefile("rwb") as stream:
            send(stream, {"device_id": device_id, "public": device_public})
            reply = receive(stream)
            gateway_public = reply["public"]
            fields = (device_id, device_public, gateway_public, reply["challenge"])

            gateway_identity.verify(
                bytes.fromhex(reply["signature"]), signed_data("gateway", *fields)
            )
            peer_key = X25519PublicKey.from_public_bytes(bytes.fromhex(gateway_public))
            shared_secret = ephemeral.exchange(peer_key)
            send(stream, {"signature": identity.sign(signed_data("device", *fields)).hex()})

            if receive(stream).get("status") != "accepted":
                raise ValueError("gateway did not acknowledge the handshake")
            print(f"PASS: {device_id} verified the gateway")
            accept_readings(stream, shared_secret, fields)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IoT simulator handshake")
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("gateway")
    device = modes.add_parser("device")
    device.add_argument("device_id", choices=("device-01", "device-02", "device-03"))
    device.add_argument("temperatures", nargs="+", type=float)
    args = parser.parse_args()

    try:
        if args.mode == "gateway":
            run_gateway()
        else:
            if not all(math.isfinite(value) for value in args.temperatures):
                raise ValueError("temperatures must be finite numbers")
            run_device(args.device_id, args.temperatures)
    except KeyboardInterrupt:
        pass
          except InvalidTag:
        raise SystemExit("FAIL: encrypted record authentication failed")
    except InvalidSignature:
        raise SystemExit("FAIL: identity signature verification failed")
    except (ValueError, KeyError, TypeError, OSError) as err:
        raise SystemExit(f"FAIL: {err}")
