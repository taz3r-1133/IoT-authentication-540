
Secure IoT: Device Authentication and Signed Firmware Updates
A gateway receives a temperature reading labeled device-02. How can it tell who sent it and whether it has already accepted that message? When a sensor receives new firmware, how can it verify that the vendor approved those exact bytes?

This project explores both questions with three simulated temperature sensors, a gateway, and a firmware vendor. Everything runs in Python on one computer. The team built a baseline and a protected implementation, then measured the cost of adding the checks.

How it works
Baseline. A device sends a temperature and a device label as plain JSON. The gateway validates the fields and acknowledges the reading. A separate installer saves a firmware file and its supplied version. These workflows demonstrate the basic jobs of collecting data and updating software.

Protected readings. The gateway knows each enrolled device’s public key. The device and gateway authenticate a fresh X25519 key exchange with Ed25519 signatures. HKDF derives session keys, and AES-256-GCM protects readings and receipts. The gateway expects the next counter in sequence, allowing two successive temperature values to be equal while recognizing a duplicated record.

Protected firmware. The vendor signs a manifest describing the release version, target device type, file size, and SHA-256 digest. The device verifies the signature, checks the image against the manifest, and compares the incoming version with its installed version. It saves the verified bytes and version together in SQLite.

What the team observed
Enrollment: A test gateway with an empty registry rejected a connecting device before accepting a reading.
Duplicate reading: During an authenticated session, the gateway accepted record 1. A test wrapper then presented the same bytes inside the gateway while it expected record 2. The receiver rejected the duplicate.
Firmware integrity: A changed image had the same length as the original. The installer detected the SHA-256 mismatch and retained the installed version.
Rollback: After installing signed version 2, the device rejected genuine signed version 1. The signature established vendor approval; the stored version determined whether the release was eligible.
The baseline gateway accepted the label device01, which was absent from the protected registry when checked. Baseline findings for duplicate readings, changed firmware, and rollback come from reviewing the code.

Performance on the team computer
One outgoing reading grew from 50 to 132 bytes (+82 bytes, 164% overhead).
Sender preparation took 3.32 µs per baseline reading and 15.39 µs per protected reading.
Signing a firmware manifest took 41.96 µs; verifying its signature took 122.41 µs.
All 30 measured handshakes succeeded. Median local session setup was 15.304 ms.
The reading measurements cover the application record and sender-side preparation. The handshake measurement includes local TCP connection setup and authentication. These desktop measurements describe the simulator’s workload.

Repository map
gateway.py — Receives baseline JSON readings on 127.0.0.1:5400.
device.py — Sends a baseline temperature and reads the acknowledgement.
firmware.py — Installs unsigned samples and reads baseline state in device_state/.
provision.py — Creates local device, gateway and vendor identities and trust files.
check_identity.py — Verifies a device signature using the registered public key.
handshake.py — Runs the standalone authenticated session setup.
secure_readings.py — Runs the integrated handshake, encrypted readings and receipts.
secure_firmware.py — Signs manifests, verifies updates and stores device state in .local-iot/secure-firmware.sqlite3.
Project guides
The accompanying IoT command guide covers Windows setup and the live demo. Guide to IoT Project explains the design, experiments, and results for readers new to the project.

Talha Abubakr Syed, Mohammed Faisal Jahangir, and Ammar Azam Ibrahimi





120K
