"""Creates a local Certificate Authority (CA) and a server certificate signed by it.

This copies how real HTTPS works: a CA signs the server's certificate, and the
browser trusts the server because it trusts the CA.
"""
import datetime, ipaddress, os
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")
CA_CRT, CA_KEY = os.path.join(CERT_DIR, "ca.crt"), os.path.join(CERT_DIR, "ca.key")
SRV_CRT, SRV_KEY = os.path.join(CERT_DIR, "server.crt"), os.path.join(CERT_DIR, "server.key")


def _save_key(key, path):
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))


def _save_cert(cert, path):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def create_certificates(force=False):
    if not force and all(os.path.exists(p) for p in (CA_CRT, SRV_CRT, SRV_KEY)):
        return False
    os.makedirs(CERT_DIR, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Certificate Authority (self-signed root)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CNS Project Demo Root CA"),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CNS Course Project")])
    ca_cert = (x509.CertificateBuilder()
               .subject_name(ca_name).issuer_name(ca_name)
               .public_key(ca_key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(minutes=5))
               .not_valid_after(now + datetime.timedelta(days=825))
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                            content_commitment=False, key_encipherment=False,
                                            data_encipherment=False, key_agreement=False,
                                            encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
               .sign(ca_key, hashes.SHA256()))

    # 2. Server certificate for localhost, signed by the CA
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
                                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure Web Server Demo")]))
                .issuer_name(ca_name)
                .public_key(srv_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=397))
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))

    _save_key(ca_key, CA_KEY); _save_cert(ca_cert, CA_CRT)
    _save_key(srv_key, SRV_KEY)
    # server.crt holds the full chain: server certificate, then the CA
    with open(SRV_CRT, "wb") as f:
        f.write(srv_cert.public_bytes(serialization.Encoding.PEM))
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    return True


def describe(path=SRV_CRT):
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificates(f.read())[0]
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "valid_from": cert.not_valid_before_utc.strftime("%d %b %Y"),
        "valid_to": cert.not_valid_after_utc.strftime("%d %b %Y"),
        "key": "ECDSA P-256", "signature": "SHA-256 with ECDSA",
        "serial": format(cert.serial_number, "x")[:16] + "...",
    }


if __name__ == "__main__":
    print("Created new certificates." if create_certificates() else "Certificates already exist.")
    print(describe())
