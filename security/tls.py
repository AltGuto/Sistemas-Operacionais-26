"""TLS do agente (servidor) e do controlador (cliente) — Pessoa 4.

Decisões do grupo aplicadas:
- O agente guarda certificado + chave privada; o controlador recebe só o
  certificado público esperado e o usa como única âncora de confiança.
- O controlador sempre valida o certificado e o nome do agente. Não existe opção
  para desativar a validação.
- O canal TLS é estabelecido antes de qualquer credencial (AUTH).

Uso em tempo de execução: só a biblioteca padrão (ssl).
Geração do certificado: exige o pacote `cryptography` (ver requirements.txt):

    python -m security.tls gerar-certificado --nome agente-so --saida certs
"""

import argparse
import ipaddress
import os
import ssl
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_SERVER_NAME = "agente-so"
MIN_TLS_VERSION = ssl.TLSVersion.TLSv1_2


class TLSConfigError(Exception):
    """Configuração TLS ausente ou inválida (mensagem sem conteúdo secreto)."""


def _require_file(path, description):
    path = Path(path)
    if not path.is_file():
        raise TLSConfigError(f"{description} não encontrado: {path}")
    return str(path)


# ---------------------------------------------------------------------------
# Contextos
# ---------------------------------------------------------------------------

def server_context(cert_file, key_file):
    """Contexto do agente: apresenta o certificado local; não pede certificado do cliente."""
    cert_file = _require_file(cert_file, "Certificado do agente")
    key_file = _require_file(key_file, "Chave privada do agente")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = MIN_TLS_VERSION
    try:
        context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    except (ssl.SSLError, OSError):
        raise TLSConfigError("Não foi possível carregar o certificado/chave do agente.") from None
    # Sem tickets de sessão TLS 1.3: não usamos retomada de sessão, e esses registros
    # de controle pós-handshake faziam o cliente esperar o timeout inteiro na
    # primeira leitura (o select acusa bytes, mas nenhum dado JSON chega).
    context.num_tickets = 0
    return context


def client_context(agent_cert_file):
    """Contexto do controlador: confia SOMENTE no certificado esperado do agente."""
    agent_cert_file = _require_file(agent_cert_file, "Certificado esperado do agente")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # já exige certificado e hostname
    context.minimum_version = MIN_TLS_VERSION
    try:
        context.load_verify_locations(cafile=agent_cert_file)
    except (ssl.SSLError, OSError):
        raise TLSConfigError("Certificado esperado do agente inválido.") from None
    # Reforço explícito: nunca rebaixar estas opções para contornar erros.
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    return context


# ---------------------------------------------------------------------------
# Wrappers usados pela camada de transporte da Pessoa 1
# ---------------------------------------------------------------------------

def make_server_wrapper(cert_file, key_file):
    """Devolve tls_wrapper(raw_socket) -> SSLSocket para AgentServer."""
    context = server_context(cert_file, key_file)

    def envolver_tls_servidor(raw_socket):
        try:
            # O timeout já configurado no socket limita o handshake.
            return context.wrap_socket(raw_socket, server_side=True)
        except Exception:
            raw_socket.close()
            raise

    return envolver_tls_servidor


def make_client_wrapper(agent_cert_file, server_hostname=DEFAULT_SERVER_NAME):
    """Devolve tls_wrapper(raw_socket) -> SSLSocket para Connection.

    server_hostname é o nome gravado no certificado (SAN), independente do IP
    usado para conectar. Assim o controlador conecta pelo IP do laboratório e
    ainda verifica que fala com o agente certo.
    """
    if not server_hostname:
        raise TLSConfigError("Informe o nome esperado no certificado do agente.")
    context = client_context(agent_cert_file)

    def envolver_tls_cliente(raw_socket):
        try:
            return context.wrap_socket(raw_socket, server_hostname=server_hostname)
        except Exception:
            raw_socket.close()
            raise

    return envolver_tls_cliente


# ---------------------------------------------------------------------------
# Geração do certificado autoassinado do agente
# ---------------------------------------------------------------------------

def generate_certificate(output_dir, server_name=DEFAULT_SERVER_NAME, ip_addresses=(),
                         days=365, overwrite=False):
    """Cria agent.crt (público) e agent.key (privada) em output_dir.

    Retorna (caminho_certificado, caminho_chave). Não sobrescreve arquivos
    existentes sem overwrite=True.
    """
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError:
        raise TLSConfigError(
            "Pacote 'cryptography' não instalado. Rode: pip install -r requirements.txt") from None

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = output_dir / "agent.crt", output_dir / "agent.key"
    if not overwrite and (cert_path.exists() or key_path.exists()):
        raise TLSConfigError(f"Já existe certificado em {output_dir}. Use --sobrescrever.")

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, server_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Trabalho de SO - Agente"),
    ])
    san = [x509.DNSName(server_name)]
    san += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_addresses]
    now = datetime.now(timezone.utc)
    public_key = key.public_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        # Autoassinado e usado como âncora de confiança no controlador.
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=False,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False)
        .sign(key, hashes.SHA256())
    )

    key_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # Chave privada criada com permissão restrita quando o SO permite.
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key_bytes)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cert_path), str(key_path)


def certificate_fingerprint(cert_file):
    """SHA-256 do certificado (útil para conferir visualmente nos dois PCs)."""
    import hashlib
    pem = Path(_require_file(cert_file, "Certificado")).read_text(encoding="ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Ferramentas TLS do trabalho de SO.")
    sub = parser.add_subparsers(dest="comando", required=True)
    gen = sub.add_parser("gerar-certificado", help="Cria agent.crt e agent.key.")
    gen.add_argument("--nome", default=DEFAULT_SERVER_NAME,
                     help="Nome do agente gravado no certificado (padrão: agente-so).")
    gen.add_argument("--ip", action="append", default=[],
                     help="IP do agente a incluir no certificado (opcional, repetível).")
    gen.add_argument("--saida", default="certs", help="Pasta de saída (padrão: certs).")
    gen.add_argument("--dias", type=int, default=365)
    gen.add_argument("--sobrescrever", action="store_true")
    fp = sub.add_parser("impressao-digital", help="Mostra o SHA-256 de um certificado.")
    fp.add_argument("certificado")
    args = parser.parse_args(argv)
    try:
        if args.comando == "gerar-certificado":
            cert, key = generate_certificate(args.saida, args.nome, args.ip, args.dias,
                                             args.sobrescrever)
            print(f"Certificado público: {cert}  (copiar para o controlador)")
            print(f"Chave privada:       {key}  (fica SOMENTE no agente; nunca no Git)")
            print(f"SHA-256: {certificate_fingerprint(cert)}")
        else:
            print(certificate_fingerprint(args.certificado))
    except TLSConfigError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main())
