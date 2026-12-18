"""Seeds the Certmesh fuzz corpus from the published vectors.

Writes the vector frames (document), the vector proofs in the proof target's
input form (proof), the typed words (words) and join strings built from the
vector pin (join_string), and peer-port messages encoded as
docs/reference/certmesh-links.md section 7 gives them, with the vector proofs
inside (messages), into fuzz/corpus/<target>/, named by content hash.
Inputs over 64 KiB are left out. Every key in the vectors is a test value.

Run from the repository root:  python -B fuzz/seed_from_vectors.py
"""

import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "docs", "reference", "certmesh-vectors.json")
LIMIT = 64 * 1024


def put(target: str, data: bytes) -> None:
    if len(data) > LIMIT:
        return
    folder = os.path.join(ROOT, "fuzz", "corpus", target)
    os.makedirs(folder, exist_ok=True)
    name = "seed-" + hashlib.sha1(data).hexdigest()
    with open(os.path.join(folder, name), "wb") as fh:
        fh.write(data)


def main() -> None:
    with open(VECTORS, encoding="utf-8") as fh:
        v = json.load(fh)
    frames = {k: bytes.fromhex(x) for k, x in v["frames"].items()}
    for frame in frames.values():
        put("document", frame)
    for case in v["requests"]:
        put("document", bytes.fromhex(case["frame"]))
    # The proof target reads frames, each after a 3-byte big-endian length.
    for case in v["proofs"]:
        data = b"".join(len(frames[n]).to_bytes(3, "big") + frames[n] for n in case["frames"])
        put("proof", data)
    for case in v["words"]:
        put("words", case["text"].encode("utf-8"))
    pin = v["pin"]
    for text in (
        f"koi-join-1:{pin}",
        f"koi-join-1:{pin}/{pin}",
        f"koi-join-1:{pin}+{'77' * 32}@192.0.2.10:5642,[2001:db8::7]:5642",
    ):
        put("join_string", text.encode("ascii"))
    # Peer-port messages: u8 kind, u32 length, payload.
    def msg(kind: int, payload: bytes) -> bytes:
        return bytes([kind]) + len(payload).to_bytes(4, "big") + payload

    opening = msg(12, (5641).to_bytes(2, "big") + bytes([1, 1]) + (2).to_bytes(2, "big"))
    pin_bytes = bytes.fromhex(pin)
    holds = [
        msg(9, (1).to_bytes(8, "big") + (3).to_bytes(8, "big") + pin_bytes
            + bytes([answered]) + (2).to_bytes(2, "big")
            + (1_700_000_000_000).to_bytes(8, "big") + (0).to_bytes(8, "big"))
        for answered in (0, 1)
    ]
    addresses = msg(8, (2).to_bytes(2, "big")
                    + b"\x77" * 32 + bytes([4]) + bytes([192, 0, 2, 10]) + (5641).to_bytes(2, "big")
                    + b"\x78" * 32 + bytes([6]) + bytes.fromhex("20010db8" + "00" * 11 + "07")
                    + (5641).to_bytes(2, "big"))
    small = [
        opening, *holds, addresses,
        msg(3, b""), msg(5, b"\x01"), msg(10, b"\x01"), msg(10, b"\x02"),
        msg(11, (1).to_bytes(2, "big") + b"\x77" * 32),
        msg(2, (0).to_bytes(2, "big")),
        msg(6, (1).to_bytes(4, "big") + b'{"op":"status"}'),
        msg(7, (1).to_bytes(4, "big") + b'{"ok":true}'),
    ]
    for m in small:
        put("messages", m)
    put("messages", b"".join(small))
    for case in v["proofs"]:
        names = case["frames"]
        if not 1 <= len(names) <= 255:
            continue
        payload = bytes([len(names)]) + b"".join(
            len(frames[n]).to_bytes(4, "big") + frames[n] for n in names)
        put("messages", opening + msg(1, payload) + msg(3, b""))


if __name__ == "__main__":
    main()
