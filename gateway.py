import json
import socketserver


HOST = "127.0.0.1"
PORT = 5400


class ReadingHandler(socketserver.StreamRequestHandler):
    def handle(self):
        # Each device sends one JSON reading followed by a newline.
        line = self.rfile.readline(4097)
        if len(line) > 4096 or not line.endswith(b"\n"):
            self.wfile.write(b"ERROR: expected one short JSON line\n")
            return

        try:
            reading = json.loads(line)
            device_id = reading["device_id"]
            temperature = reading["temperature_c"]

            if not isinstance(device_id, str) or not device_id.strip():
                raise ValueError("invalid device ID")
            if type(temperature) not in (int, float):
                raise ValueError("invalid temperature")
        except (ValueError, KeyError, TypeError):
            self.wfile.write(b"ERROR: invalid reading\n")
            return

        print(f"Received from {device_id}: {temperature} °C", flush=True)
        self.wfile.write(b"OK\n")


if __name__ == "__main__":
    with socketserver.TCPServer((HOST, PORT), ReadingHandler) as gateway:
        print(f"Gateway listening on {HOST}:{PORT}. Press Ctrl+C to stop.")
        try:
            gateway.serve_forever()
        except KeyboardInterrupt:
            pass
