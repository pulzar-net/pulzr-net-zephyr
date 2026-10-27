#!/usr/bin/env python3
# Copyright (c) 2026 Parkeze, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Write src/fixtures.h: test JWTs, the CBOR other encoders produce, and a PKI.

The expected CBOR comes from cbor2, not from the SDK, so the tests compare the
SDK's bytes with an independent encoder's. The assertion key is a test key
made for this file and used nowhere else; it is committed on purpose.
Run it again only to change the fixtures.
"""

import base64
import datetime
import ipaddress
import json
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = Path(__file__).parent
KEY = HERE / "assertion-test-key.pem"
EUI = "a8610afffe330001"
NOW = 1793051900


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt(key, claims, alg="ES256"):
    head = b64url(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(claims, separators=(",", ":")).encode())
    der = key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return f"{head}.{body}.{b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def c_bytes(name, b):
    rows = [", ".join(f"0x{x:02x}" for x in b[i:i + 12]) for i in range(0, len(b), 12)]
    return f"static const uint8_t {name}[] = {{\n\t" + ",\n\t".join(rows) + ",\n};\n"


def c_str(name, pem):
    return f"static const char {name}[] =\n" + "\n".join(
        f"\t\"{line}\\n\"" for line in pem.strip().splitlines()) + ";\n"


def pem(obj):
    if isinstance(obj, x509.Certificate):
        return obj.public_bytes(serialization.Encoding.PEM).decode()
    return obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def cert(subject_key, cn, issuer_key, issuer, ca=False, sans=None, eku=None):
    """A certificate in the profile of parkeze.net's stack/dev-pki/make.py."""
    now = datetime.datetime(2026, 10, 1, tzinfo=datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name)
         .issuer_name(issuer.subject if issuer is not None else name)
         .public_key(subject_key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                          content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False,
                                          encipher_only=False, decipher_only=False), critical=True)
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()),
                            critical=False)
    else:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
            issuer_key.public_key()), critical=False)
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def pki():
    """The broker's chain and a device's, as the local stack makes them: the
    broker CA signs the broker, the device CA the devices. Fixed keys, so only
    the signatures change when this runs again."""
    device_ca_key, broker_ca_key, broker_key, device_key = (
        ec.derive_private_key(n, ec.SECP256R1()) for n in (101, 102, 103, 104))
    device_ca = cert(device_ca_key, "Parkeze Net local device CA", device_ca_key, None, ca=True)
    broker_ca = cert(broker_ca_key, "Parkeze Net local broker CA", broker_ca_key, None, ca=True)
    broker = cert(broker_key, "localhost", broker_ca_key, broker_ca,
                  sans=[x509.DNSName("localhost"), x509.DNSName("mosquitto"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))],
                  eku=ExtendedKeyUsageOID.SERVER_AUTH)
    device = cert(device_key, EUI, device_ca_key, device_ca, eku=ExtendedKeyUsageOID.CLIENT_AUTH)
    d = device_key.private_numbers().private_value.to_bytes(32, "big")
    return [c_str("fix_device_ca", pem(device_ca)), c_str("fix_broker_ca", pem(broker_ca)),
            c_str("fix_broker_cert", pem(broker)), c_str("fix_broker_key", pem(broker_key)),
            c_str("fix_device_cert", pem(device)), c_bytes("fix_device_key", d)]


def main():
    if not KEY.exists():
        k = ec.generate_private_key(ec.SECP256R1())
        KEY.write_bytes(k.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    key = serialization.load_pem_private_key(KEY.read_bytes(), None)
    other = ec.derive_private_key(12345, ec.SECP256R1())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    good = {"iss": "parkeze-net", "aud": EUI, "sub": "u-123", "name": "A. Technician",
            "role": "operator", "iat": NOW - 20, "exp": NOW + 40}
    tokens = {
        "JWT_OPERATOR": jwt(key, good),
        "JWT_VIEWER": jwt(key, {**good, "role": "viewer"}),
        "JWT_WRONG_AUD": jwt(key, {**good, "aud": "a8610afffe330002"}),
        "JWT_WRONG_ISS": jwt(key, {**good, "iss": "someone-else"}),
        "JWT_BAD_ROLE": jwt(key, {**good, "role": "root"}),
        "JWT_OTHER_KEY": jwt(other, good),
        "JWT_HS256": jwt(key, good, alg="HS256"),
        # sub and name as long as the SDK keeps (63 bytes): the header the
        # HTTP server must capture whole.
        "JWT_FULL": jwt(key, {**good, "sub": "u-" + "0123456789abcdef" * 3 + "0123456789abc",
                              "name": "A. Technician of the Night Shift, Building 7, South Parking Lot"}),
    }
    assert len(tokens["JWT_FULL"]) < 512, "longer than the HTTP server captures"
    # A signature with one byte changed.
    t = tokens["JWT_OPERATOR"]
    sig = bytearray(base64.urlsafe_b64decode(t.split(".")[2] + "=="))
    sig[10] ^= 1
    tokens["JWT_TAMPERED"] = ".".join(t.split(".")[:2] + [b64url(bytes(sig))])

    # An up batch: two entries; 44.8 and 45.1 are float64 in any encoder.
    up = {"seq": 4182, "r": [
        {"ts": 1793051880, "v": {"a.num": 44.8, "b.bool": True, "c.int": 2}},
        {"ts": 1793051940, "v": {"a.num": 45.1}},
    ]}
    event = {"seq": 4183, "ts": 1793051880, "name": "ev.one", "sev": "critical",
             "data": {"alarm": "airflow", "bit": 3}}

    out = ["/* Generated by fixtures/make_fixtures.py. Do not edit. */", "",
           "#include <stdint.h>", "",
           f"#define FIX_EUI \"{EUI}\"", f"#define FIX_NOW {NOW}", "",
           "static const char fix_assertion_pub[] =",
           "\n".join(f"\t\"{line}\\n\"" for line in pub.strip().splitlines()) + ";", ""]
    for name, tok in tokens.items():
        out.append(f"#define FIX_{name} \"{tok}\"")
    out.append("")
    out.append(c_bytes("fix_up", cbor2.dumps(up)))
    out.append(c_bytes("fix_event", cbor2.dumps(event)))
    out.extend(pki())
    (HERE.parent / "src" / "fixtures.h").write_text("\n".join(out))


if __name__ == "__main__":
    main()
