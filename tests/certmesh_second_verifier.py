"""Independent second verifier for the Certmesh document format, version 1.

Built from docs/reference/certmesh-format.md alone. Runs every section of
docs/reference/certmesh-vectors.json and reports each disagreement.

Python standard library only; public-key operations go through the openssl
command-line tool (3.5 or later, for ML-DSA-65).

Run from the repository root:  python -B tests/certmesh_second_verifier.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "docs", "reference", "certmesh-vectors.json")

# ---------------------------------------------------------------- constants

MAX_FRAME = 262_144
MAX_PROOF_FRAMES = 255
MAX_PROOF_BYTES = 16 * 1024 * 1024
MAX_REMEMBERED = 16_384
KEY_LEN = 1952
SIG_LEN = 3309
POINT_LEN = 65
TOLERANCE_MS = 300_000

DOC_ROSTER, DOC_STAMP, DOC_REQUEST = 1, 2, 3
SIGNING_LABEL = {
    DOC_ROSTER: b"koi-certmesh/roster/v1\0",
    DOC_STAMP: b"koi-certmesh/stamp/v1\0",
    DOC_REQUEST: b"koi-certmesh/request/v1\0",
}
L_NEW_RECOVERY = b"koi-certmesh/roster-new-recovery/v1\0"
L_KEY_ID = b"koi-certmesh/key-id/v1\0"
L_COSIGNER_ID = b"koi-certmesh/cosigner-id/v1\0"
L_ROSTER_HASH = b"koi-certmesh/roster-hash/v1\0"
L_REQUEST_HASH = b"koi-certmesh/request-hash/v1\0"
L_INVITE_TAG = b"koi-certmesh/invite-tag/v1\0"

MLDSA65_SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200")
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

BIP39_URL = ("https://raw.githubusercontent.com/bitcoin/bips/"
             "ce1862ac6bcffa1dd20aad858380e51e66e949ea/bip-0039/english.txt")
BIP39_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


class Fault(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def tagged_hash(label: bytes, data: bytes) -> bytes:
    return hashlib.sha256(label + data).digest()


def key_id(key: bytes) -> bytes:
    return tagged_hash(L_KEY_ID, key)


# ---------------------------------------------------------------- openssl

_TMP = tempfile.mkdtemp(prefix="certmesh-second-")
_counter = [0]


def _tmpfile(data: bytes, suffix: str) -> str:
    _counter[0] += 1
    path = os.path.join(_TMP, f"f{_counter[0]}{suffix}")
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True)


_MLDSA_CACHE: dict[bytes, bool] = {}


def mldsa65_verify(key: bytes, message: bytes, signature: bytes) -> bool:
    """FIPS 204 ML-DSA-65, pure mode, empty context. Results are memoised,
    since sequences offer the same frames many times."""
    memo = hashlib.sha256(hashlib.sha256(key).digest() + hashlib.sha256(message).digest()
                          + hashlib.sha256(signature).digest()).digest()
    if memo in _MLDSA_CACHE:
        return _MLDSA_CACHE[memo]
    pub = _tmpfile(MLDSA65_SPKI_PREFIX + key, ".der")
    msg = _tmpfile(message, ".bin")
    sig = _tmpfile(signature, ".sig")
    try:
        r = _run(["pkeyutl", "-verify", "-pubin", "-inkey", pub, "-keyform", "DER",
                  "-rawin", "-in", msg, "-sigfile", sig])
        ok = r.returncode == 0
    finally:
        for p in (pub, msg, sig):
            os.remove(p)
    _MLDSA_CACHE[memo] = ok
    return ok


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def p256_verify_digest(point: bytes, digest: bytes, r: bytes, s: bytes) -> bool:
    """ECDSA P-256 over a SHA-256 digest; r, s are minimal positive mpint bodies."""
    # r and s are already minimal positive two's-complement, which is the DER
    # INTEGER content; this only wraps them for openssl.
    ints = b"".join(b"\x02" + _der_len(len(x)) + x for x in (r, s))
    der_sig = b"\x30" + _der_len(len(ints)) + ints
    pub = _tmpfile(P256_SPKI_PREFIX + point, ".der")
    dig = _tmpfile(digest, ".bin")
    sig = _tmpfile(der_sig, ".sig")
    try:
        res = _run(["pkeyutl", "-verify", "-pubin", "-inkey", pub, "-keyform", "DER",
                    "-in", dig, "-sigfile", sig])
        return res.returncode == 0
    finally:
        for p in (pub, dig, sig):
            os.remove(p)


def mldsa65_public_from_seed(seed: bytes) -> bytes:
    priv = os.path.join(_TMP, "mldsa.pem")
    pub = os.path.join(_TMP, "mldsa-pub.der")
    r = _run(["genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", f"hexseed:{seed.hex()}",
              "-out", priv])
    if r.returncode:
        raise RuntimeError(r.stderr.decode(errors="replace"))
    r = _run(["pkey", "-in", priv, "-pubout", "-outform", "DER", "-out", pub])
    if r.returncode:
        raise RuntimeError(r.stderr.decode(errors="replace"))
    with open(pub, "rb") as fh:
        der = fh.read()
    os.remove(priv)
    os.remove(pub)
    if not der.startswith(MLDSA65_SPKI_PREFIX) or len(der) != len(MLDSA65_SPKI_PREFIX) + KEY_LEN:
        raise RuntimeError("unexpected ML-DSA-65 SubjectPublicKeyInfo")
    return der[len(MLDSA65_SPKI_PREFIX):]


def p256_public_from_scalar(d: int) -> bytes:
    # SEC 1 ECPrivateKey without the optional public key; openssl computes it.
    body = (b"\x02\x01\x01" + b"\x04\x20" + d.to_bytes(32, "big")
            + b"\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07")
    key = _tmpfile(b"\x30" + _der_len(len(body)) + body, ".der")
    pub = os.path.join(_TMP, "ec-pub.der")
    try:
        r = _run(["ec", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER",
                  "-out", pub])
        if r.returncode:
            raise RuntimeError(r.stderr.decode(errors="replace"))
        with open(pub, "rb") as fh:
            der = fh.read()
    finally:
        os.remove(key)
        if os.path.exists(pub):
            os.remove(pub)
    if not der.startswith(P256_SPKI_PREFIX) or len(der) != len(P256_SPKI_PREFIX) + 65:
        raise RuntimeError("unexpected P-256 SubjectPublicKeyInfo")
    return der[len(P256_SPKI_PREFIX):]


# ---------------------------------------------------------------- KDFs

def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


# ---------------------------------------------------------------- reader

class Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise Fault("truncated")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def flag(self) -> bool:
        v = self.u8()
        if v > 1:
            raise Fault("non-canonical-flag")
        return v == 1

    def hash(self) -> bytes:
        return self.take(32)

    def key(self) -> bytes:
        return self.take(KEY_LEN)

    def point(self) -> bytes:
        p = self.take(POINT_LEN)
        if p[0] != 0x04:
            raise Fault("point-encoding")
        return p

    def label(self) -> bytes:
        n = self.u8()
        b = self.take(n)
        if not label_ok(b):
            raise Fault("label")
        return b

    def dnsname(self) -> bytes:
        n = self.u8()
        b = self.take(n)
        if not (1 <= n <= 253) or not all(label_ok(p) for p in b.split(b".")):
            raise Fault("dns-name")
        return b

    def der(self, maximum: int) -> bytes:
        n = self.u16()
        if not (1 <= n <= maximum):
            raise Fault("der-length")
        return self.take(n)

    def address(self) -> tuple[int, bytes]:
        fam = self.u8()
        if fam == 4:
            a = self.take(4)
            if a == b"\0" * 4 or (a[0] & 0xF0) == 0xE0 or a == b"\xff" * 4:
                raise Fault("address")
        elif fam == 6:
            a = self.take(16)
            if (a == b"\0" * 16 or a[0] == 0xFF
                    or a[:12] == b"\0" * 10 + b"\xff\xff"):
                raise Fault("address")
        else:
            raise Fault("address")
        return fam, a

    def end(self) -> None:
        if self.pos != len(self.data):
            raise Fault("trailing-bytes")


_LABEL_CHARS = set(b"abcdefghijklmnopqrstuvwxyz0123456789-")


def label_ok(b: bytes) -> bool:
    return (1 <= len(b) <= 63 and all(c in _LABEL_CHARS for c in b)
            and b[0] != 0x2D and b[-1] != 0x2D)


# ---------------------------------------------------------------- frame

@dataclass
class Attestation:
    kind: int
    id: bytes
    data: bytes


@dataclass
class Frame:
    doc_type: int
    body: bytes
    attestations: list[Attestation]


ATT_LEN_OK = {
    1: lambda n: n == SIG_LEN,
    2: lambda n: 1 <= n <= 512,
    3: lambda n: n == 32,
    4: lambda n: n == SIG_LEN,
}


def split_frame(raw: bytes) -> Frame:
    if len(raw) > MAX_FRAME:
        raise Fault("oversized")
    r = Reader(raw)
    doc_type = r.u8()
    if doc_type not in SIGNING_LABEL:
        raise Fault("document-type")
    if r.u8() != 1:
        raise Fault("version")
    body = r.take(r.u32())
    count = r.u8()
    if not (1 <= count <= 3):
        raise Fault("attestation-count")
    atts: list[Attestation] = []
    for _ in range(count):
        kind = r.u8()
        if kind not in ATT_LEN_OK:
            raise Fault("attestation-kind")
        aid = r.hash()
        n = r.u16()
        if not ATT_LEN_OK[kind](n):
            raise Fault("attestation-length")
        data = r.take(n)
        if atts and (atts[-1].kind, atts[-1].id) >= (kind, aid):
            raise Fault("attestation-order")
        atts.append(Attestation(kind, aid, data))
    r.end()
    return Frame(doc_type, body, atts)


def split_expect(raw: bytes, doc_type: int) -> Frame:
    f = split_frame(raw)
    if f.doc_type != doc_type:
        raise Fault("document-type")
    return f


# ---------------------------------------------------------------- roster

@dataclass
class Head:
    epoch: int
    number: int
    signed_at_ms: int
    linked: bool
    pin: bytes | None = None
    previous: bytes | None = None
    anchor: bytes | None = None
    length: int = 0


@dataclass
class Member:
    key_id: bytes
    name: bytes
    duties: int
    evidence: int
    role: int
    cert: bytes | None


@dataclass
class Roster:
    head: Head
    body: bytes
    hash: bytes
    recovery: list[tuple[int, bytes, bytes]] = field(default_factory=list)  # role, key, id
    operators: list[tuple[bytes, bytes, bytes]] = field(default_factory=list)  # key, id, name
    cosigner: tuple[bytes, bytes, bytes] | None = None  # point, application, cosigner id
    window_s: int = 0
    suffix: bytes = b""
    web: tuple[bytes, bytes] | None = None
    authority: bytes = b""
    members: list[Member] = field(default_factory=list)
    guests: list = field(default_factory=list)
    removed: list[bytes] = field(default_factory=list)
    restored: list[bytes] = field(default_factory=list)
    mode: int = 0
    join: tuple | None = None
    revocation: bytes | None = None

    @property
    def mesh_pin(self) -> bytes:
        return self.hash if not self.head.linked else self.head.pin

    def member(self, kid: bytes) -> Member | None:
        for m in self.members:
            if m.key_id == kid:
                return m
        return None

    def keepers(self) -> list[Member]:
        return [m for m in self.members if m.duties & 1]


def read_head(body: bytes) -> Head:
    r = Reader(body)
    h = Head(epoch=r.u64(), number=r.u64(), signed_at_ms=r.u64(), linked=r.flag())
    if h.linked:
        h.pin, h.previous, h.anchor = r.hash(), r.hash(), r.hash()
    h.length = r.pos
    # 3.1 rules, run once the head is read
    if not h.linked and (h.epoch != 0 or h.number != 0):
        raise Fault("genesis-position")
    if h.linked and h.number < 1:
        raise Fault("number")
    return h


def parse_roster_body(body: bytes) -> Roster:
    # Section 11: each field is checked as it is read, in layout order; the
    # rules listed after a structure run once that structure is read, in the
    # order listed.
    head = read_head(body)
    ro = Roster(head=head, body=body, hash=tagged_hash(L_ROSTER_HASH, body))
    r = Reader(body, head.length)

    # 3.2 authority section: read
    auth_start = r.pos
    n = r.u8()
    if not (1 <= n <= 2):
        raise Fault("recovery-keys")
    for _ in range(n):
        role = r.u8()
        k = r.key()
        ro.recovery.append((role, k, key_id(k)))
    n = r.u8()
    if n > 8:
        raise Fault("list-length")
    for _ in range(n):
        k = r.key()
        ro.operators.append((k, key_id(k), r.label()))
    cosigner_kind = None
    if r.flag():
        cosigner_kind = r.u8()
        point = r.point()
        app = r.take(r.u8())
        ro.cosigner = (point, app, tagged_hash(L_COSIGNER_ID, point + app))
    ro.window_s = r.u32()
    ro.suffix = r.dnsname()
    if r.flag():
        ro.web = (r.der(8192), r.der(8192))
    ro.authority = body[auth_start:r.pos]

    # 3.2 rules, in the order listed
    roles = [role for role, _, _ in ro.recovery]
    known = [x for x in roles if x in (1, 2)]
    if roles[0] != 1 or any(a >= b for a, b in zip(known, known[1:])):
        raise Fault("recovery-keys")
    if any(x not in (1, 2) for x in roles):
        raise Fault("recovery-role")
    op_ids = [kid for _, kid, _ in ro.operators]
    if any(a >= b for a, b in zip(op_ids, op_ids[1:])):
        raise Fault("operator-order")
    op_names = [name for _, _, name in ro.operators]
    if len(set(op_names)) != len(op_names):
        raise Fault("operator-name")
    if ro.cosigner is not None:
        app = ro.cosigner[1]
        if (not (1 <= len(app) <= 64) or not all(0x21 <= c <= 0x7E for c in app)
                or not app.startswith(b"ssh:")):
            raise Fault("cosigner-application")
        if cosigner_kind != 1:
            raise Fault("cosigner-kind")
    if not (3600 <= ro.window_s <= 604_800):
        raise Fault("stamp-window")
    authority_ids = [kid for _, _, kid in ro.recovery] + op_ids
    if len(set(authority_ids)) != len(authority_ids):
        raise Fault("key-reuse")

    # 3.3 operational section: read
    n = r.u16()
    if n > 1024:
        raise Fault("list-length")
    for _ in range(n):
        kid = r.hash()
        name = r.label()
        duties, evidence, role = r.u8(), r.u8(), r.u8()
        cert = r.der(8192) if r.flag() else None
        ro.members.append(Member(kid, name, duties, evidence, role, cert))
    n = r.u16()
    if n > 256:
        raise Fault("list-length")
    for _ in range(n):
        name = r.label()
        addr = r.address()
        route = r.u8()
        thumb = r.hash() if r.flag() else None
        ro.guests.append((name, addr, route, thumb))
    n = r.u16()
    if n > 4096:
        raise Fault("list-length")
    for _ in range(n):
        ro.removed.append(r.hash())
    n = r.u16()
    if n > 1024:
        raise Fault("list-length")
    for _ in range(n):
        ro.restored.append(r.hash())
    ro.mode = r.u8()
    if ro.mode not in (0, 1):
        raise Fault("mode")
    if r.flag():
        deadline = r.u64()
        cap = r.u16()
        if not (1 <= cap <= 1024):
            raise Fault("join-cap")
        ro.join = (deadline, cap, r.flag())
    if r.flag():
        ro.revocation = r.der(65535)
    r.end()

    # 3.3 rules, in the order listed
    def ascending(xs):
        return all(a < b for a, b in zip(xs, xs[1:]))

    member_ids = [m.key_id for m in ro.members]
    if not ascending(member_ids):
        raise Fault("member-order")
    guest_names = [g[0] for g in ro.guests]
    if not ascending(guest_names):
        raise Fault("guest-order")
    if not ascending(ro.removed):
        raise Fault("removed-order")
    if not ascending(ro.restored):
        raise Fault("restored-order")
    member_set = set(member_ids)
    if any(k not in member_set for k in ro.restored):
        raise Fault("restored-unlisted")
    if any(m.duties & ~0x07 for m in ro.members):
        raise Fault("duties")
    if sum(1 for m in ro.members if m.duties & 0x02) > 1:
        raise Fault("guest-issuer")
    if any(m.evidence not in (1, 2, 3, 4, 5) for m in ro.members):
        raise Fault("evidence")
    if any(m.role not in (1, 2) for m in ro.members):
        raise Fault("role")
    if any(g[2] not in (1, 2, 3) for g in ro.guests):
        raise Fault("guest-route")
    names = [m.name for m in ro.members] + guest_names
    if len(set(names)) != len(names):
        raise Fault("name-reuse")
    all_ids = member_ids + ro.removed + authority_ids
    if len(set(all_ids)) != len(all_ids):
        raise Fault("key-reuse")
    return ro


def kind1(frame: Frame) -> list[Attestation]:
    return [a for a in frame.attestations if a.kind == 1]


def verify_first_roster(pin: bytes, raw: bytes) -> Roster:
    """Section 3.4."""
    f = split_expect(raw, DOC_ROSTER)
    head = read_head(f.body)
    if head.linked:
        raise Fault("not-genesis")
    if tagged_hash(L_ROSTER_HASH, f.body) != pin:
        raise Fault("pin")
    if len(kind1(f)) != 1:
        raise Fault("signature-count")
    if len(f.attestations) != 1:
        raise Fault("attestation-set")
    ro = parse_roster_body(f.body)
    sig = f.attestations[0]
    role1 = ro.recovery[0]
    if sig.id != role1[2]:
        raise Fault("signer")
    if not mldsa65_verify(role1[1], SIGNING_LABEL[DOC_ROSTER] + f.body, sig.data):
        raise Fault("signature")
    if ro.removed or ro.restored:
        raise Fault("genesis-removed")
    return ro


def verify_cosignature(point: bytes, app: bytes, m: bytes, blob: bytes) -> None:
    def string(r: Reader) -> bytes:
        try:
            return r.take(r.u32())
        except Fault:
            raise Fault("cosignature-encoding")

    def mpint(r: Reader) -> bytes:
        v = string(r)
        if not v or v[0] & 0x80:
            raise Fault("cosignature-encoding")  # zero or negative
        if v[0] == 0 and (len(v) == 1 or not v[1] & 0x80):
            raise Fault("cosignature-encoding")  # needless leading zero
        if len(v.lstrip(b"\0")) > 32 or (v[0] == 0 and len(v) > 33):
            raise Fault("cosignature-encoding")
        return v

    r = Reader(blob)
    if string(r) != b"sk-ecdsa-sha2-nistp256@openssh.com":
        raise Fault("cosignature-type")
    inner = Reader(string(r))
    rr, ss = mpint(inner), mpint(inner)
    if inner.pos != len(inner.data):
        raise Fault("cosignature-encoding")
    try:
        flags = r.u8()
        counter = r.take(4)
    except Fault:
        raise Fault("cosignature-encoding")
    if r.pos != len(blob):
        raise Fault("cosignature-encoding")
    if not flags & 0x01:
        raise Fault("cosignature-no-touch")

    def s(x: bytes) -> bytes:
        return len(x).to_bytes(4, "big") + x

    sshsig = (b"SSHSIG" + s(b"koi-certmesh-roster-v1") + s(b"") + s(b"sha512")
              + s(hashlib.sha512(m).digest()))
    signed = (hashlib.sha256(app).digest() + bytes([flags]) + counter
              + hashlib.sha256(sshsig).digest())
    if not p256_verify_digest(point, hashlib.sha256(signed).digest(), rr, ss):
        raise Fault("cosignature")


@dataclass
class Linked:
    roster: Roster
    starts: bool
    drops: bool = False


def verify_linked_roster(anchor: Roster, raw: bytes) -> Linked:
    """Section 3.5."""
    f = split_expect(raw, DOC_ROSTER)
    head = read_head(f.body)
    if not head.linked:
        raise Fault("genesis-elsewhere")
    if head.pin != anchor.mesh_pin:
        raise Fault("other-mesh")
    if head.anchor != anchor.hash:
        raise Fault("anchor")
    sigs = kind1(f)
    if len(sigs) != 1:
        raise Fault("signature-count")
    sig = sigs[0]
    m = SIGNING_LABEL[DOC_ROSTER] + f.body
    if head.epoch > anchor.head.epoch:
        if head.epoch != anchor.head.epoch + 1:
            raise Fault("epoch")
        others = [a for a in f.attestations if a.kind != 1]
        if any(a.kind != 4 for a in others) or len(others) > 1:
            raise Fault("attestation-set")
        k4 = others[0] if others else None
        keys = {kid: k for _, k, kid in anchor.recovery}
        if sig.id not in keys:
            raise Fault("signer")
        if not mldsa65_verify(keys[sig.id], m, sig.data):
            raise Fault("signature")
        ro = parse_roster_body(f.body)
        n_list = [(role, k) for role, k, _ in ro.recovery]
        p_list = [(role, k) for role, k, _ in anchor.recovery]
        if n_list == p_list:
            if k4 is not None:
                raise Fault("attestation-set")
        else:
            if sig.id != anchor.recovery[0][2]:
                raise Fault("recovery-change-signer")
            if ro.recovery[0][1] != anchor.recovery[0][1]:
                if k4 is None:
                    raise Fault("new-recovery-missing")
                if k4.id != ro.recovery[0][2]:
                    raise Fault("attestation-set")
                if not mldsa65_verify(ro.recovery[0][1], L_NEW_RECOVERY + f.body, k4.data):
                    raise Fault("signature")
            elif k4 is not None:
                raise Fault("attestation-set")
        n_keys = {k for _, k in n_list}
        drops = any(k not in n_keys for _, k in p_list)
        return Linked(ro, True, drops)
    elif head.epoch == anchor.head.epoch and head.number > anchor.head.number:
        keys = {kid: k for k, kid, _ in anchor.operators}
        if sig.id not in keys:
            raise Fault("signer")
        if not mldsa65_verify(keys[sig.id], m, sig.data):
            raise Fault("signature")
        if anchor.cosigner is not None:
            point, app, cid = anchor.cosigner
            k2 = [a for a in f.attestations if a.kind == 2]
            if not k2:
                raise Fault("cosignature-missing")
            if len(k2) != 1 or k2[0].id != cid or len(f.attestations) != 2:
                raise Fault("attestation-set")
            verify_cosignature(point, app, m, k2[0].data)
        elif len(f.attestations) != 1:
            raise Fault("attestation-set")
        a = anchor.authority
        if f.body[head.length:head.length + len(a)] != a:
            raise Fault("authority-changed")
        if any(x.kind == 4 for x in f.attestations):  # already caught above
            raise Fault("attestation-set")
        ro = parse_roster_body(f.body)
        if ro.authority != anchor.authority:  # cannot differ; belt
            raise Fault("authority-changed")
        if ro.restored:
            raise Fault("restore-outside-epoch-start")
        return Linked(ro, False)
    raise Fault("position")


@dataclass
class Proof:
    roster: Roster
    starts: list[Linked]  # epoch starts, in chain order; first is the first roster


def verify_proof(pin: bytes, frames: list[bytes]) -> Proof:
    """Section 3.6."""
    if not (1 <= len(frames) <= MAX_PROOF_FRAMES):
        raise Fault("proof-length")
    if sum(len(x) for x in frames) > MAX_PROOF_BYTES:
        raise Fault("proof-size")
    first = verify_first_roster(pin, frames[0])
    starts = [Linked(first, True, False)]
    last = first
    for i, raw in enumerate(frames[1:], start=1):
        ln = verify_linked_roster(starts[-1].roster, raw)
        if ln.starts:
            starts.append(ln)
        elif i != len(frames) - 1:
            raise Fault("proof-order")
        last = ln.roster
    return Proof(last, starts)


# ---------------------------------------------------------------- member state

def rank(ro: Roster) -> tuple:
    # lower hash ranks higher: invert the bytes so that larger means higher
    return (ro.head.epoch, ro.head.number, bytes(255 - b for b in ro.hash))


class MemberState:
    """Sections 3.7 and 3.8."""

    def __init__(self, pin: bytes, first_frame: bytes, checkpoint: bytes | None):
        self.pin = pin
        self.proof = verify_proof(pin, [first_frame])
        self.checkpoint = checkpoint if checkpoint is not None else pin
        self.remembered: set[bytes] = set()

    @property
    def held(self) -> Roster:
        return self.proof.roster

    def listed(self) -> list[str]:
        return [m.key_id.hex() for m in self.held.members if m.key_id not in self.remembered]

    def state(self) -> dict:
        return {"roster": self.held.hash.hex(), "checkpoint": self.checkpoint.hex(),
                "listed": self.listed(), "remembered": len(self.remembered)}

    def offer(self, frames: list[bytes]) -> dict:
        out = self._judge(frames)
        out.update(self.state())
        return out

    def _judge(self, frames: list[bytes]) -> dict:
        # 1. verify
        try:
            proof = verify_proof(self.pin, frames)
        except Fault as e:
            return {"result": "invalid", "fault": e.code}
        ro = proof.roster
        # 2. order
        if rank(ro) <= rank(self.held):
            return {"result": "ignored"}
        # 3. checkpoint
        if not any(s.roster.hash == self.checkpoint for s in proof.starts):
            return {"result": "invalid", "fault": "retired-recovery"}
        # 4. new state
        held_starts = {s.roster.hash for s in self.proof.starts}
        checkpoint = self.checkpoint
        rem = set(self.remembered)
        new_starts = [s for s in proof.starts if s.roster.hash not in held_starts]
        for s in new_starts:
            e = s.roster
            keep = {m.key_id for m in e.members} | set(e.removed)
            rem = {k for k in rem if k in keep}
            rem -= set(e.restored)
            rem |= set(e.removed)
            if s.drops:
                checkpoint = e.hash
        if not any(s.roster.hash == ro.hash for s in new_starts):
            rem |= set(ro.removed)
        if len(rem) > MAX_REMEMBERED:
            return {"result": "invalid", "fault": "removal-limit"}
        # 5. adopt
        old = self.remembered
        self.proof, self.checkpoint, self.remembered = proof, checkpoint, rem
        return {"result": "adopted",
                "removed": sorted(k.hex() for k in rem - old),
                "forgotten": sorted(k.hex() for k in old - rem),
                "refused": [m.key_id.hex() for m in ro.members if m.key_id in rem]}


# ---------------------------------------------------------------- stamp

@dataclass
class Stamp:
    pin: bytes
    roster: bytes
    epoch: int
    number: int
    stamped_at_ms: int
    keeper: bytes
    keeper_id: bytes


def verify_stamp(raw: bytes, held: Roster, removed: set[bytes], pin: bytes) -> Stamp:
    f = split_expect(raw, DOC_STAMP)
    if len(f.attestations) != 1 or f.attestations[0].kind != 1:
        raise Fault("attestation-set")
    sig = f.attestations[0]
    if len(f.body) < 88 + KEY_LEN:
        raise Fault("truncated")
    keeper = f.body[88:88 + KEY_LEN]
    kid = key_id(keeper)
    if kid != sig.id:
        raise Fault("signer")
    m = held.member(kid)
    if m is None or not m.duties & 1:
        raise Fault("not-a-keeper")
    if kid in removed:
        raise Fault("removed-keeper")
    if not mldsa65_verify(keeper, SIGNING_LABEL[DOC_STAMP] + f.body, sig.data):
        raise Fault("signature")
    r = Reader(f.body)
    st = Stamp(r.hash(), r.hash(), r.u64(), r.u64(), r.u64(), r.key(), kid)
    r.end()
    if st.pin != pin:
        raise Fault("other-mesh")
    if (st.roster, st.epoch, st.number) != (held.hash, held.head.epoch, held.head.number):
        raise Fault("other-roster")
    return st


# ---------------------------------------------------------------- freshness

def freshness(held: Roster, removed: set[bytes], stamps: list[Stamp], now: int):
    if held.head.signed_at_ms > now + TOLERANCE_MS:
        return "clock", None
    keepers = {m.key_id for m in held.keepers()}
    if not keepers:
        return "unbounded", None
    latest = held.head.signed_at_ms
    future = False
    for st in stamps:
        if st.keeper_id not in keepers or st.keeper_id in removed or st.roster != held.hash:
            continue
        if st.stamped_at_ms > now + TOLERANCE_MS:
            future = True
            continue
        latest = max(latest, st.stamped_at_ms)
    until = latest + held.window_s * 1000
    if now <= until:
        return "fresh", until
    if future:
        return "clock", None
    return "stale", until


# ---------------------------------------------------------------- request

@dataclass
class Request:
    pin: bytes
    machine_key: bytes
    name: bytes
    created_at_ms: int
    role: int
    point: bytes | None
    hash: bytes
    invite: Attestation | None


def verify_request(raw: bytes, pin: bytes) -> Request:
    f = split_expect(raw, DOC_REQUEST)
    kinds = [a.kind for a in f.attestations]
    if kinds not in ([1], [1, 3]):
        raise Fault("attestation-set")
    sig = f.attestations[0]
    if len(f.body) < 32 + KEY_LEN:
        raise Fault("truncated")
    mkey = f.body[32:32 + KEY_LEN]
    if key_id(mkey) != sig.id:
        raise Fault("signer")
    if not mldsa65_verify(mkey, SIGNING_LABEL[DOC_REQUEST] + f.body, sig.data):
        raise Fault("signature")
    r = Reader(f.body)
    rq_pin, rq_key, name, created = r.hash(), r.key(), r.label(), r.u64()
    role = r.u8()
    if role not in (1, 2):
        raise Fault("role")
    point = r.point() if r.flag() else None
    r.end()
    if rq_pin != pin:
        raise Fault("other-mesh")
    return Request(rq_pin, rq_key, name, created, role, point,
                   tagged_hash(L_REQUEST_HASH, f.body),
                   f.attestations[1] if len(f.attestations) == 2 else None)


def invite_keys(secret: bytes) -> tuple[bytes, bytes]:
    salt = b"koi-certmesh/invite/v1"
    return hkdf_sha256(salt, secret, b"id", 32), hkdf_sha256(salt, secret, b"mac", 32)


def invite_vouches(rq: Request, body: bytes, secret: bytes) -> bool:
    iid, mac = invite_keys(secret)
    if rq.invite is None or rq.invite.id != iid:
        return False
    tag = hmac.new(mac, L_INVITE_TAG + body, hashlib.sha256).digest()
    return hmac.compare_digest(tag, rq.invite.data)


# ---------------------------------------------------------------- words

def bip39_words() -> list[str]:
    cache = os.path.join(tempfile.gettempdir(), "certmesh-second-bip39")
    path = os.path.join(cache, "english.txt")
    data = None
    if os.path.exists(path):
        with open(path, "rb") as fh:
            data = fh.read()
        if hashlib.sha256(data).hexdigest() != BIP39_SHA256:
            data = None
    if data is None:
        with urllib.request.urlopen(BIP39_URL, timeout=30) as resp:
            data = resp.read()
        if hashlib.sha256(data).hexdigest() != BIP39_SHA256:
            raise RuntimeError("BIP-39 word list does not match its SHA-256")
        os.makedirs(cache, exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    words = data.decode("ascii").split("\n")
    if words and words[-1] == "":
        words.pop()
    if len(words) != 2048:
        raise RuntimeError("BIP-39 list does not hold 2048 words")
    return words


def phrase(request_hash: bytes, words: list[str]) -> str:
    out = hashlib.pbkdf2_hmac("sha256", request_hash, b"koi-certmesh/phrase/v1", 600_000, 8)
    v = int.from_bytes(out, "big") >> (64 - 44)
    return " ".join(words[(v >> (33 - 11 * i)) & 0x7FF] for i in range(4))


_SEPARATORS = b" \t\n\x0c\r"  # section 12; a vertical tab (0x0b) is part of a word


def words_to_secret(text: str, words: list[str]) -> bytes:
    # Section 12: ASCII case folding only, split on five separator bytes.
    index = {w.encode("ascii"): i for i, w in enumerate(words)}
    raw = text.encode("utf-8")
    folded = bytes(c + 32 if 0x41 <= c <= 0x5A else c for c in raw)
    for sep in _SEPARATORS[1:]:
        folded = folded.replace(bytes([sep]), b" ")
    parts = [p for p in folded.split(b" ") if p]
    if len(parts) != 24:
        raise Fault("word-count")
    if any(p not in index for p in parts):
        raise Fault("unknown-word")
    v = 0
    for p in parts:
        v = (v << 11) | index[p]
    raw = v.to_bytes(33, "big")
    secret, check = raw[:32], raw[32]
    if hashlib.sha256(secret).digest()[0] != check:
        raise Fault("words-checksum")
    return secret


def secret_to_words(secret: bytes, words: list[str]) -> str:
    v = int.from_bytes(secret + hashlib.sha256(secret).digest()[:1], "big")
    return " ".join(words[(v >> (11 * (23 - i))) & 0x7FF] for i in range(24))


def derive(secret: bytes) -> tuple[bytes, bytes, int, bytes]:
    salt = b"koi-certmesh/words/v1"
    seed = hkdf_sha256(salt, secret, b"koi-certmesh/recovery-key/v1", 32)
    for counter in range(256):
        d = int.from_bytes(hkdf_sha256(
            salt, secret, b"koi-certmesh/web-authority-key/v1" + bytes([counter]), 32), "big")
        if 1 <= d < P256_N:
            break
    else:
        raise RuntimeError("no web authority scalar")
    return seed, mldsa65_public_from_seed(seed), d, p256_public_from_scalar(d)


# ---------------------------------------------------------------- vector run

class Tally:
    def __init__(self):
        self.sections: dict[str, list[int]] = {}  # section -> [agreed, total]

    def record(self, section: str, name: str, problems: list[str]) -> None:
        s = self.sections.setdefault(section, [0, 0])
        s[1] += 1
        if problems:
            print(f"DISAGREE {section} / {name}: " + "; ".join(problems))
        else:
            s[0] += 1

    def outcome(self, section, name, exp_valid, got_valid, exp_fault, got_fault, extra):
        problems = list(extra)
        if exp_valid != got_valid:
            problems.insert(0, f"validity expected {'valid' if exp_valid else 'invalid'}, "
                               f"got {'valid' if got_valid else 'invalid'}")
        if exp_fault != got_fault:
            problems.append(f"fault expected {exp_fault!r}, got {got_fault!r}")
        self.record(section, name, problems)


SECTIONS = ("proofs", "stamps", "requests", "sequences", "freshness", "derivation", "words")


def main() -> int:
    t0 = time.monotonic()
    with open(VECTORS, encoding="utf-8") as fh:
        vec = json.load(fh)
    frames = {k: bytes.fromhex(v) for k, v in vec["frames"].items()}
    pin = bytes.fromhex(vec["pin"])
    tally = Tally()

    def load(ref: str) -> bytes:
        return frames[ref] if ref in frames else bytes.fromhex(ref)

    # counts (section 12): refuse a file whose arrays have other lengths
    counts = vec.get("counts")
    count_problems = []
    if not isinstance(counts, dict):
        count_problems.append("no counts object")
    else:
        for name in sorted(set(counts) | set(SECTIONS)):
            have = len(vec[name]) if isinstance(vec.get(name), list) else None
            if counts.get(name) != have:
                count_problems.append(f"{name}: counts says {counts.get(name)!r}, array holds {have!r}")
    tally.record("counts", "array lengths", count_problems)

    # proofs
    for v in vec["proofs"]:
        extra, fault, ro = [], None, None
        case_pin = bytes.fromhex(v["pin"]) if v.get("pin") else pin
        try:
            ro = verify_proof(case_pin, [load(x) for x in v["frames"]]).roster
        except Fault as e:
            fault = e.code
        if ro is not None and v["expect"] == "valid":
            if ro.hash.hex() != v["roster_hash"]:
                extra.append(f"roster_hash {ro.hash.hex()}")
            if ro.head.epoch != v["epoch"] or ro.head.number != v["number"]:
                extra.append(f"position {ro.head.epoch}/{ro.head.number}")
            if ro.mode != v["mode"]:
                extra.append(f"mode {ro.mode}")
        tally.outcome("proofs", v["name"], v["expect"] == "valid", ro is not None,
                      v["fault"], fault, extra)

    # stamps
    for v in vec["stamps"]:
        fault, ok = None, False
        try:
            held = verify_proof(pin, [load(x) for x in v["proof"]]).roster
            removed = {bytes.fromhex(x) for x in v["removed"]}
            verify_stamp(load(v["stamp"]), held, removed, pin)
            ok = True
        except Fault as e:
            fault = e.code
        tally.outcome("stamps", v["name"], v["expect"] == "valid", ok, v["fault"], fault, [])

    # requests
    words = bip39_words()
    for v in vec["requests"]:
        extra, fault, rq = [], None, None
        raw = load(v["frame"])
        try:
            rq = verify_request(raw, bytes.fromhex(v["pin"]))
        except Fault as e:
            fault = e.code
        if rq is not None and v["expect"] == "valid":
            if rq.hash.hex() != v["request_hash"]:
                extra.append(f"request_hash {rq.hash.hex()}")
            ph = phrase(rq.hash, words)
            if ph != v["phrase"]:
                extra.append(f"phrase {ph!r}")
            secret = v.get("invite_secret")
            vouches = (invite_vouches(rq, split_frame(raw).body, bytes.fromhex(secret))
                       if secret else None)
            if vouches != v.get("invite_vouches"):
                extra.append(f"invite_vouches {vouches!r}")
            if "invite_id" in v and invite_keys(bytes.fromhex(secret))[0].hex() != v["invite_id"]:
                extra.append("invite_id")
        tally.outcome("requests", v["name"], v["expect"] == "valid", rq is not None,
                      v["fault"], fault, extra)

    # sequences
    first_frame = next((raw for raw in frames.values()
                        if _body_hash(raw) == pin), None)
    for v in vec["sequences"]:
        extra = []
        cp = bytes.fromhex(v["checkpoint"]) if v.get("checkpoint") else None
        st = MemberState(pin, first_frame, cp)
        if len(v["offers"]) != len(v["steps"]):
            extra.append(f"{len(v['offers'])} offers but {len(v['steps'])} steps")
        for i, (offer, want) in enumerate(zip(v["offers"], v["steps"])):
            got = st.offer([load(x) for x in offer])
            for k in sorted(set(got) | set(want)):
                if got.get(k, "<absent>") != want.get(k, "<absent>"):
                    extra.append(f"step {i} {k}: expected {want.get(k, '<absent>')!r}, "
                                 f"got {got.get(k, '<absent>')!r}")
        tally.record("sequences", v["name"], extra)

    # freshness
    for v in vec["freshness"]:
        extra = []
        try:
            held = verify_proof(pin, [load(x) for x in v["proof"]]).roster
            removed = set(held.removed)
            stamps = []
            for s in v["stamps"]:
                try:
                    stamps.append(verify_stamp(load(s), held, removed, pin))
                except Fault as e:
                    extra.append(f"stamp refused: {e.code}")
            answer, boundary = freshness(held, removed, stamps, v["now_ms"])
            if (answer, boundary) != (v["expect"], v["boundary_ms"]):
                extra.append(f"expected {v['expect']}/{v['boundary_ms']}, got {answer}/{boundary}")
        except Fault as e:
            extra.append(f"proof refused: {e.code}")
        tally.record("freshness", v["name"], extra)

    # derivation
    for v in vec["derivation"]:
        extra = []
        entropy = bytes.fromhex(v["entropy"])
        try:
            secret = words_to_secret(v["words"], words)
            if secret != entropy:
                extra.append("words decode to another secret")
        except Fault as e:
            extra.append(f"words refused: {e.code}")
            secret = entropy
        if secret_to_words(entropy, words) != v["words"]:
            extra.append("entropy encodes to other words")
        seed, pub, d, point = derive(secret)
        if seed.hex() != v["recovery_seed"]:
            extra.append("recovery_seed")
        if pub.hex() != v["recovery_public"]:
            extra.append("recovery_public")
        if f"{d:064x}" != v["web_authority_scalar"]:
            extra.append("web_authority_scalar")
        if point.hex() != v["web_authority_public"]:
            extra.append("web_authority_public")
        tally.record("derivation", v["entropy"][:8], extra)

    # words
    for v in vec["words"]:
        fault, ok = None, False
        try:
            words_to_secret(v["text"], words)
            ok = True
        except Fault as e:
            fault = e.code
        tally.outcome("words", v["name"], v["expect"] == "valid", ok, v["fault"], fault, [])

    elapsed = time.monotonic() - t0
    parts = [f"{name} {a}/{n}" for name, (a, n) in tally.sections.items()]
    agreed = sum(a for a, _ in tally.sections.values())
    total = sum(n for _, n in tally.sections.values())
    print(f"agreed {agreed} of {total}: " + ", ".join(parts) + f"; {elapsed:.1f} s")
    return 0 if agreed == total else 1


def _body_hash(raw: bytes) -> bytes | None:
    try:
        f = split_frame(raw)
    except Fault:
        return None
    return tagged_hash(L_ROSTER_HASH, f.body) if f.doc_type == DOC_ROSTER else None


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(_TMP, ignore_errors=True)
