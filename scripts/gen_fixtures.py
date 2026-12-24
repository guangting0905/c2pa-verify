#!/usr/bin/env python3
"""Generate synthetic C2PA-like verification fixtures for c2pa-verify tests.

The script creates:
  * a P-256 test root and leaf certificate (FOR TESTING ONLY),
  * a minimal CBOR claim, a detached COSE_Sign1 signature, actions and
    c2pa.hash.data assertions, wrapped in JUMBF and embedded in PNG / JPEG / WebP,
  * negative fixtures (tampered pixels, bad signature, no manifest, malformed).

Outputs:
  testdata/fixtures.mbt   (hex strings embedded in the MoonBit test package)
  testdata/anchor.der     (root certificate, for optional manual CLI checks)

No private keys are written to disk.
Run: python scripts/gen_fixtures.py
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import struct
import zlib
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata"

UUID_STORE = bytes.fromhex("6332706100110010800000aa00389b71")
UUID_MANIFEST = bytes.fromhex("63326d6100110010800000aa00389b71")
UUID_CLAIM = bytes.fromhex("6332636c00110010800000aa00389b71")
UUID_SIGNATURE = bytes.fromhex("6332637300110010800000aa00389b71")
UUID_ASSERTIONS = bytes.fromhex("6332617300110010800000aa00389b71")
UUID_ASSERTION = bytes.fromhex("6332706100110010800000aa00389b71")

NOW = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)


def make_ca() -> tuple[ec.EllipticCurvePrivateKey, bytes, ec.EllipticCurvePrivateKey, bytes]:
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "c2pa-verify Test Root")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "c2pa-verify Test Signer")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(root_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    return (
        root_key,
        root_cert.public_bytes(serialization.Encoding.DER),
        leaf_key,
        leaf_cert.public_bytes(serialization.Encoding.DER),
    )


def der_ecdsa_to_raw(der: bytes) -> bytes:
    # ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
    assert der[0] == 0x30
    idx = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    assert der[idx] == 0x02
    r_len = der[idx + 1]
    r = der[idx + 2 : idx + 2 + r_len]
    idx = idx + 2 + r_len
    assert der[idx] == 0x02
    s_len = der[idx + 1]
    s = der[idx + 2 : idx + 2 + s_len]
    return r.lstrip(b"\x00").rjust(32, b"\x00") + s.lstrip(b"\x00").rjust(32, b"\x00")


def jumb_box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + kind + body


def jumd(label: str, type_uuid: bytes) -> bytes:
    payload = type_uuid + b"\x03" + label.encode("utf-8") + b"\x00"
    return jumb_box(b"jumd", payload)


def assertion_box(label: str, value: dict) -> tuple[bytes, bytes]:
    cbor_bytes = cbor2.dumps(value)
    box = jumb_box(
        b"jumb",
        jumd(label, UUID_ASSERTION) + jumb_box(b"cbor", cbor_bytes),
    )
    # C2PA claim assertion hash covers the superbox payload after its 8-byte header,
    # i.e. the description box plus the content box.
    return box, hashlib.sha256(box[8:]).digest()


def build_store(
    leaf_key: ec.EllipticCurvePrivateKey,
    leaf_der: bytes,
    root_der: bytes,
    mime: str,
    exclusion_start: int,
    exclusion_length: int,
    hard_hash: bytes,
    bad_signature: bool,
    v2: bool = False,
) -> tuple[bytes, str]:
    actions = {
        "actions": [
            {"action": "c2pa.created"},
            {"action": "c2pa.edited", "parameters": {"name": "test edit"}},
        ]
    }
    hash_data = {
        "exclusions": [{"start": exclusion_start, "length": exclusion_length}],
        "name": "jumbf manifest",
        "alg": "sha256",
        "hash": hard_hash,
    }
    actions_label = "c2pa.actions.v2" if v2 else "c2pa.actions"
    actions_box, actions_digest = assertion_box(actions_label, actions)
    hash_box, hash_digest = assertion_box("c2pa.hash.data", hash_data)
    assertions = jumb_box(
        b"jumb",
        jumd("c2pa.assertions", UUID_ASSERTIONS) + actions_box + hash_box,
    )

    entries = [
        {
            "url": f"self#jumbf=c2pa.assertions/{actions_label}",
            "hash": actions_digest,
        },
        {
            "url": "self#jumbf=c2pa.assertions/c2pa.hash.data",
            "hash": hash_digest,
        },
    ]
    if v2:
        claim = {
            "dc:title": "synthetic-v2",
            "instanceID": "xmp.iid:00000000-0000-4000-8000-000000000001",
            "claim_generator_info": {"name": "c2pa-verify-test", "version": "0.1"},
            "signature": "self#jumbf=c2pa.signature",
            "created_assertions": entries,
            "alg": "sha256",
        }
        claim_label = "c2pa.claim.v2"
    else:
        claim = {
            "dc:format": mime,
            "claim_generator": "c2pa-verify-test/0.1",
            "claim_generator_info": [{"name": "c2pa-verify-test", "version": "0.1"}],
            "signature": "self#jumbf=c2pa.signature",
            "assertions": entries,
            "alg": "sha256",
            "instanceID": "xmp:iid:00000000-0000-4000-8000-000000000001",
        }
        claim_label = "c2pa.claim"
    claim_bytes = cbor2.dumps(claim)
    claim_box = jumb_box(
        b"jumb", jumd(claim_label, UUID_CLAIM) + jumb_box(b"cbor", claim_bytes)
    )

    protected = cbor2.dumps({1: -7, 33: [leaf_der, root_der]})
    sig_structure = cbor2.dumps(["Signature1", protected, b"", claim_bytes])
    der_sig = leaf_key.sign(sig_structure, ec.ECDSA(hashes.SHA256()))
    raw_sig = bytearray(der_ecdsa_to_raw(der_sig))
    if bad_signature:
        raw_sig[0] ^= 0xFF
    cose_bytes = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, None, bytes(raw_sig)]))
    signature_box = jumb_box(
        b"jumb",
        jumd("c2pa.signature", UUID_SIGNATURE) + jumb_box(b"cbor", cose_bytes),
    )

    manifest = jumb_box(
        b"jumb",
        jumd("urn:uuid:00000000-0000-4000-8000-000000000002", UUID_MANIFEST)
        + assertions
        + claim_box
        + signature_box,
    )
    store = jumb_box(b"jumb", jumd("c2pa", UUID_STORE) + manifest)
    return store, "c2pa-verify-test/0.1"


def base_image(fmt: str) -> bytes:
    img = Image.new("RGB", (16, 16), (40, 120, 200))
    # A few differing pixels so the compressed payload is non-trivial.
    for x in range(16):
        img.putpixel((x, x), (x * 15 % 256, 200 - x * 5, 30))
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def embed_png(base: bytes, store: bytes) -> tuple[bytes, int, int]:
    assert base[-12:-8] == b"\x00\x00\x00\x00" and base[-8:-4] == b"IEND"
    chunk = struct.pack(">I", len(store)) + b"caBX" + store
    chunk += struct.pack(">I", zlib.crc32(b"caBX" + store) & 0xFFFFFFFF)
    out = base[:-12] + chunk + base[-12:]
    start = len(base) - 12
    return out, start, len(chunk)


def embed_jpeg(base: bytes, store: bytes) -> tuple[bytes, int, int]:
    parts = []
    chunk_size = 60000
    chunks = [store[i : i + chunk_size] for i in range(0, len(store), chunk_size)]
    for idx, part in enumerate(chunks, start=1):
        payload = b"JP" + b"\x02\x11" + b"\x00\x00" + struct.pack(">H", idx) + part
        seg_len = len(payload) + 2
        parts.append(b"\xff\xeb" + struct.pack(">H", seg_len) + payload)
    out = base[:2] + b"".join(parts) + base[2:]
    return out, 2, sum(len(p) for p in parts)


def embed_webp(base: bytes, store: bytes) -> tuple[bytes, int, int]:
    chunk = b"C2PA" + struct.pack("<I", len(store)) + store
    if len(store) & 1:
        chunk += b"\x00"
    out = bytearray(base + chunk)
    struct.pack_into("<I", out, 4, len(out) - 8)
    return bytes(out), len(base), len(chunk)


def build_fixture(
    fmt: str,
    mime: str,
    embed,
    leaf_key,
    leaf_der: bytes,
    root_der: bytes,
    bad_signature: bool = False,
    v2: bool = False,
) -> tuple[bytes, int, int]:
    base = base_image(fmt)
    start, length = 0, 1
    for _ in range(10):
        probe, _ = build_store(
            leaf_key, leaf_der, root_der, mime, start, length, b"\x00" * 32, bad_signature, v2
        )
        asset, new_start, new_length = embed(base, probe)
        if (new_start, new_length) != (start, length):
            start, length = new_start, new_length
            continue
        hard_hash = hashlib.sha256(asset[:start] + asset[start + length :]).digest()
        store, _ = build_store(
            leaf_key, leaf_der, root_der, mime, start, length, hard_hash, bad_signature, v2
        )
        final_asset, final_start, final_length = embed(base, store)
        if (final_start, final_length) == (start, length):
            return final_asset, final_start, final_length
        start, length = final_start, final_length
    raise RuntimeError("fixture embedding did not converge")


def hex_literal(name: str, data: bytes) -> str:
    return f"let {name} : String = \"{data.hex()}\"\n"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    _, root_der, leaf_key, leaf_der = make_ca()
    (OUT / "anchor.der").write_bytes(root_der)

    fixtures: dict[str, bytes] = {}
    valid_png, png_start, png_len = build_fixture(
        "PNG", "image/png", embed_png, leaf_key, leaf_der, root_der
    )
    valid_jpeg, _, _ = build_fixture(
        "JPEG", "image/jpeg", embed_jpeg, leaf_key, leaf_der, root_der
    )
    valid_webp, _, _ = build_fixture(
        "WEBP", "image/webp", embed_webp, leaf_key, leaf_der, root_der
    )
    fixtures["fixture_png"] = valid_png
    valid_v2_png, _, _ = build_fixture(
        "PNG", "image/png", embed_png, leaf_key, leaf_der, root_der, v2=True
    )
    fixtures["fixture_v2_png"] = valid_v2_png
    fixtures["fixture_jpeg"] = valid_jpeg
    fixtures["fixture_webp"] = valid_webp

    tampered = bytearray(valid_png)
    tampered[40] ^= 0x01
    fixtures["tampered_png"] = bytes(tampered)

    bad_sig_png, _, _ = build_fixture(
        "PNG", "image/png", embed_png, leaf_key, leaf_der, root_der, bad_signature=True
    )
    fixtures["bad_signature_png"] = bad_sig_png

    base_png = base_image("PNG")
    fixtures["no_manifest_png"] = base_png
    fixtures["malformed_png"] = valid_png[: max(32, png_start + 12)]

    (OUT / "valid.png").write_bytes(fixtures["fixture_png"])
    (OUT / "valid_v2.png").write_bytes(fixtures["fixture_v2_png"])
    (OUT / "valid.jpg").write_bytes(fixtures["fixture_jpeg"])
    (OUT / "valid.webp").write_bytes(fixtures["fixture_webp"])
    (OUT / "tampered.png").write_bytes(fixtures["tampered_png"])
    (OUT / "bad_signature.png").write_bytes(fixtures["bad_signature_png"])
    (OUT / "anchor.pem").write_text(
        x509.load_der_x509_certificate(root_der, None).public_bytes(
            serialization.Encoding.PEM
        ).decode("ascii"),
        encoding="utf-8",
    )
    lines = [
        "// Generated by scripts/gen_fixtures.py. Do not edit by hand.\n",
        "// Fixtures are synthetic and signed by a throwaway test key.\n\n",
    ]
    lines.append(hex_literal("fixture_anchor_hex", root_der))
    for name in [
        "fixture_png",
        "fixture_v2_png",
        "fixture_jpeg",
        "fixture_webp",
        "tampered_png",
        "bad_signature_png",
        "no_manifest_png",
        "malformed_png",
    ]:
        lines.append(hex_literal(name + "_hex", fixtures[name]))
    (ROOT / "fixtures_wbtest.mbt").write_text("".join(lines), encoding="utf-8")

    # Summary for humans.
    print("anchor DER bytes:", len(root_der))
    for name in [
        "fixture_png",
        "fixture_v2_png",
        "fixture_jpeg",
        "fixture_webp",
        "tampered_png",
        "bad_signature_png",
        "no_manifest_png",
        "malformed_png",
    ]:
        print(f"{name}: {len(fixtures[name])} bytes")
    print("wrote", ROOT / "fixtures_wbtest.mbt")


if __name__ == "__main__":
    main()
