"""One local TLS 1.3 reader for the console example, with throwaway credentials."""

from contextlib import suppress
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import time


HOST = "reader.dotnet-demo.invalid"
PIV_DOMAIN = b"Pyloros PIV authentication v1\0"
PROCESSING = (
    b"HTTP/1.1 102 Processing\r\nX-Pyloros-Protocol: 3\r\n"
    b"X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 5000\r\n\r\n"
)


def openssl(*arguments, data=None):
    return subprocess.run(
        ["openssl", *arguments], input=data, capture_output=True, check=True, timeout=10,
    ).stdout


def make_credentials():
    for role in ("ca", "server", "client", "account"):
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-out", f"{role}.key")
    openssl("req", "-new", "-x509", "-key", "ca.key", "-days", "1",
            "-subj", "/CN=Pyloros Demo CA", "-out", "ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    for role, subject, usage in (("server", HOST, "serverAuth"), ("client", "Pyloros Demo Client", "clientAuth")):
        extensions = (
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={usage}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
        )
        if role == "server":
            extensions += f"subjectAltName=DNS:{HOST}\n"
        Path(f"{role}.ext").write_text(extensions, encoding="ascii")
        openssl("req", "-new", "-key", f"{role}.key", "-subj", f"/CN={subject}", "-out", f"{role}.csr")
        openssl("x509", "-req", "-in", f"{role}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-extfile", f"{role}.ext", "-out", f"{role}.pem")
    openssl("pkey", "-in", "account.key", "-pubout", "-out", "account.pem")


def read_challenge(connection):
    data = b""
    while b"\r\n\r\n" not in data:
        packet = connection.recv(4096 - len(data))
        if not packet:
            raise ValueError("Incomplete request header")
        data += packet
    header, _, body = data.partition(b"\r\n\r\n")
    method, _, fields = header.lower().partition(b"\r\n")
    required = {b"content-length: 32", b"x-pyloros-protocol: 3", b"x-pyloros-token-kinds: piv-p256"}
    if method != b"post /v1/pyloros/challenge http/1.1" or not required.issubset(fields.split(b"\r\n")):
        raise ValueError("Unexpected loopback request")
    while len(body) < 32:
        packet = connection.recv(32 - len(body))
        if not packet:
            raise ValueError("Incomplete challenge")
        body += packet
    if len(body) != 32:
        raise ValueError("Unexpected request body size")
    return body


def serve(directory, hold_open):
    os.umask(0o077)
    if not directory.is_dir() or any(directory.iterdir()):
        raise ValueError("Expected a fresh private workspace")
    if shutil.which("openssl") is None:
        raise SystemExit("OpenSSL executable (openssl) was not found on PATH.")
    os.chdir(directory)
    make_credentials()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain("server.pem", "server.key")
    context.load_verify_locations("ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(15)
        config = (
            "connect_host = 127.0.0.1\n"
            f"port = {listener.getsockname()[1]}\n"
            f"server_dns_name = {HOST}\n"
            f"ca_cert = {directory / 'ca.pem'}\n"
            f"client_cert = {directory / 'client.pem'}\n"
            f"client_key = {directory / 'client.key'}\n"
            "timeout_ms = 5000\n"
        )
        Path("remote.conf").write_text(config, encoding="utf-8")
        print("READY", flush=True)
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(8)
            with context.wrap_socket(connection, server_side=True) as tls:
                challenge = read_challenge(tls)
                tls.sendall(PROCESSING)
                if hold_open:
                    with suppress(ConnectionResetError, ssl.SSLEOFError, TimeoutError):
                        tls.recv(1)
                    return
                time.sleep(1)
                proof = openssl("dgst", "-sha256", "-sign", "account.key", data=PIV_DOMAIN + challenge)
                header = (
                    "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 3\r\n"
                    "Content-Type: application/octet-stream\r\nX-Pyloros-Token-Kind: piv-p256\r\n"
                    f"Content-Length: {len(proof)}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                tls.sendall(header + proof)


if __name__ == "__main__":
    try:
        serve(Path(sys.argv[1]).resolve(), sys.argv[2:] == ["--hold-open"])
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Loopback reader failed ({type(error).__name__}).") from None
