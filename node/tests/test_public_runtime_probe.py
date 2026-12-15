import asyncio
import base64
import os
import ssl
from datetime import datetime, timedelta, timezone

import rfc8785
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ocw_node.crypto import strict_json_loads
from ocw_node.p2p import create_envelope, node_id_for_key, verify_envelope
from ocw_node.public_runtime import probe_public_peer


def _write_key(path, key):
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    os.chmod(path, 0o600)


def _certificate(subject, public_key, issuer, issuer_key, *, ca=False, server=False):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
    )
    if not ca:
        usages = [ExtendedKeyUsageOID.SERVER_AUTH] if server else [ExtendedKeyUsageOID.CLIENT_AUTH]
        builder = builder.add_extension(x509.ExtendedKeyUsage(usages), critical=False)
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
    return builder.sign(issuer_key, algorithm=None)


def test_probe_public_peer_verifies_mtls_and_pinned_p2p_identity(tmp_path):
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OCW test CA")])
    ca_cert = _certificate(ca_name, ca_key.public_key(), ca_name, ca_key, ca=True)

    local_key = Ed25519PrivateKey.generate()
    peer_key = Ed25519PrivateKey.generate()
    local_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OCW local validator")])
    peer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OCW peer validator")])
    local_cert = _certificate(local_name, local_key.public_key(), ca_name, ca_key)
    peer_cert = _certificate(peer_name, peer_key.public_key(), ca_name, ca_key, server=True)

    ca_path = tmp_path / "ca.pem"
    client_cert_path = tmp_path / "client.pem"
    client_key_path = tmp_path / "client-key.pem"
    server_cert_path = tmp_path / "server.pem"
    server_key_path = tmp_path / "server-key.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    client_cert_path.write_bytes(local_cert.public_bytes(serialization.Encoding.PEM))
    server_cert_path.write_bytes(peer_cert.public_bytes(serialization.Encoding.PEM))
    _write_key(client_key_path, local_key)
    _write_key(server_key_path, peer_key)

    server_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_context.verify_mode = ssl.CERT_REQUIRED
    server_context.load_cert_chain(str(server_cert_path), str(server_key_path))
    server_context.load_verify_locations(cafile=str(ca_path))

    local_node_id = node_id_for_key(local_key.public_key())
    peer_node_id = node_id_for_key(peer_key.public_key())

    async def handler(reader, writer):
        try:
            header = await reader.readexactly(4)
            size = int.from_bytes(header, "big")
            request = strict_json_loads(await reader.readexactly(size))
            verify_envelope(request, {local_node_id: local_key.public_key()})
            response = create_envelope(peer_key, "ping", {
                "in_reply_to": request["message_id"],
                "ok": True,
                "result": {"node_id": peer_node_id, "protocol_version": "0.1.0"},
            })
            frame = rfc8785.dumps(response)
            writer.write(len(frame).to_bytes(4, "big") + frame)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def exercise():
        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_context)
        try:
            port = server.sockets[0].getsockname()[1]
            key_path = tmp_path / "local-validator.pem"
            _write_key(key_path, local_key)
            config = {
                "paths": {
                    "private_key_file": key_path,
                    "tls_certificate_file": client_cert_path,
                    "tls_private_key_file": client_key_path,
                    "tls_ca_file": ca_path,
                },
                "peers": [{
                    "validator_id": "validator-peer",
                    "host": "localhost",
                    "port": port,
                    "public_key": peer_key.public_key(),
                }],
            }
            return await probe_public_peer(config, "validator-peer")
        finally:
            server.close()
            await server.wait_closed()

    result = asyncio.run(exercise())
    assert result["status"] == "peer_reachable"
    assert result["validator_id"] == "validator-peer"
    assert result["node_id"] == peer_node_id
    assert result["tls"] == "mutual_tls_verified"
    assert result["p2p_identity"] == "ed25519_signature_verified"
