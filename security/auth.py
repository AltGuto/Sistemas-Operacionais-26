"""Configuração local e autenticação por token compartilhado — Pessoa 4.

Formato do AUTH (acordado para o protocolo):

    {"tipo": "comando", "acao": "AUTH", "args": {"token": "<segredo>"}, ...}

Regras aplicadas:
- O token fica em config.json local (fora do Git), nunca no código-fonte.
- AUTH só chega aqui depois do TLS (a Pessoa 1 já recusa AUTH sem TLS).
- Comparação em tempo constante com hmac.compare_digest.
- Uma tentativa por conexão: a falha é registrada sem o token e a conexão é
  encerrada pelo transporte (AUTH_FAILED).

Gerar config.json com token novo:

    python -m security.auth gerar-config
"""

import argparse
import hmac
import json
import logging
import secrets
import sys
import threading
import time
from pathlib import Path

from security.logging_config import log_event

DEFAULT_CONFIG_PATH = "config.json"
EXAMPLE_CONFIG_PATH = "config.example.json"
MIN_TOKEN_LENGTH = 32
PLACEHOLDER_PREFIX = "TROQUE"
FAILURE_DELAY_SECONDS = 1.0  # atrasa tentativas erradas (dificulta força bruta)


class ConfigError(Exception):
    """Configuração ausente ou inválida. A mensagem nunca contém o token."""


# ---------------------------------------------------------------------------
# Configuração
# ---------------------------------------------------------------------------

def validate_token(token):
    if not isinstance(token, str) or not token:
        raise ConfigError("Token ausente na configuração.")
    if token.startswith(PLACEHOLDER_PREFIX):
        raise ConfigError("O token ainda é o valor de exemplo. Rode: python -m security.auth gerar-config")
    if len(token) < MIN_TOKEN_LENGTH:
        raise ConfigError(f"Token curto demais (mínimo {MIN_TOKEN_LENGTH} caracteres).")
    return token


def load_config(path=DEFAULT_CONFIG_PATH):
    """Lê config.json e valida o token. Caminhos relativos ficam relativos ao arquivo."""
    path = Path(path)
    if not path.is_file():
        raise ConfigError(
            f"Arquivo de configuração não encontrado: {path}. "
            f"Copie {EXAMPLE_CONFIG_PATH} ou rode: python -m security.auth gerar-config")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError):
        raise ConfigError(f"{path} não é um JSON válido.") from None
    if not isinstance(config, dict):
        raise ConfigError("A configuração deve ser um objeto JSON.")
    validate_token(config.get("token"))
    base = path.resolve().parent
    for section in ("agent", "controller"):
        if not isinstance(config.get(section, {}), dict):
            raise ConfigError(f"Seção '{section}' inválida.")
        config.setdefault(section, {})
    config["_base_dir"] = str(base)
    return config


def resolve_path(config, value):
    """Resolve um caminho da configuração relativo à pasta do config.json."""
    path = Path(value)
    return str(path if path.is_absolute() else Path(config.get("_base_dir", ".")) / path)


def auth_args(config_or_token):
    """Argumentos do AUTH enviados pelo controlador (somente dentro do TLS)."""
    token = config_or_token["token"] if isinstance(config_or_token, dict) else config_or_token
    return {"token": validate_token(token)}


def generate_config(path=DEFAULT_CONFIG_PATH, example_path=EXAMPLE_CONFIG_PATH, overwrite=False):
    """Cria config.json a partir do exemplo, com um token aleatório novo."""
    path, example_path = Path(path), Path(example_path)
    if path.exists() and not overwrite:
        raise ConfigError(f"{path} já existe. Use --sobrescrever para gerar outro token.")
    if example_path.is_file():
        config = json.loads(example_path.read_text(encoding="utf-8"))
    else:
        config = {}
    config.pop("_comentario", None)
    config["token"] = secrets.token_urlsafe(32)  # 256 bits aleatórios
    path.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------------------
# Sessão de segurança (contrato SecuritySession de agent/main.py)
# ---------------------------------------------------------------------------

class TokenSecurity:
    """Estado de autenticação de UMA conexão. Criado só depois do TLS."""

    def __init__(self, expected_token, peer=None, logger=None, failure_delay=FAILURE_DELAY_SECONDS):
        self._expected = validate_token(expected_token).encode("utf-8")
        self._peer = peer
        self._log = logger or logging.getLogger("agent.security")
        self._failure_delay = failure_delay
        self._lock = threading.Lock()
        self._authorized = False
        self._attempted = False
        self._closed = False

    def authenticate(self, args):
        with self._lock:
            if self._closed or self._attempted:
                self._authorized = False
                log_event(self._log, "AUTH recusado", logging.WARNING,
                          peer=self._peer, motivo="tentativa repetida ou sessão fechada")
                return False
            self._attempted = True
            token = args.get("token") if isinstance(args, dict) else None
            valid_shape = isinstance(args, dict) and set(args) == {"token"} and isinstance(token, str)
            # compare_digest sempre roda (mesmo com formato inválido) para manter o tempo estável.
            supplied = token.encode("utf-8") if isinstance(token, str) else b""
            matches = hmac.compare_digest(supplied, self._expected)
            self._authorized = bool(valid_shape and matches)
        if self._authorized:
            log_event(self._log, "AUTH aceito", peer=self._peer)
        else:
            log_event(self._log, "AUTH recusado", logging.WARNING, peer=self._peer,
                      motivo="formato inválido" if not valid_shape else "token incorreto")
            if self._failure_delay:
                time.sleep(self._failure_delay)
        return self._authorized

    def is_authorized(self):
        with self._lock:
            return self._authorized and not self._closed

    def close(self):
        with self._lock:
            self._closed = True
            self._authorized = False


def make_security_factory(expected_token, logger=None, failure_delay=FAILURE_DELAY_SECONDS):
    """Devolve security_factory(tls_socket, peer) para AgentServer."""
    validate_token(expected_token)

    def criar_seguranca_da_sessao(tls_socket, peer):
        return TokenSecurity(expected_token, peer, logger, failure_delay)

    return criar_seguranca_da_sessao


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Configuração local do trabalho de SO.")
    sub = parser.add_subparsers(dest="comando", required=True)
    gen = sub.add_parser("gerar-config", help="Cria config.json com token aleatório.")
    gen.add_argument("--arquivo", default=DEFAULT_CONFIG_PATH)
    gen.add_argument("--exemplo", default=EXAMPLE_CONFIG_PATH)
    gen.add_argument("--sobrescrever", action="store_true")
    chk = sub.add_parser("verificar", help="Valida config.json sem mostrar o token.")
    chk.add_argument("--arquivo", default=DEFAULT_CONFIG_PATH)
    args = parser.parse_args(argv)
    try:
        if args.comando == "gerar-config":
            path = generate_config(args.arquivo, args.exemplo, args.sobrescrever)
            print(f"Criado {path} com token novo.")
            print("Copie o MESMO config.json para o PC do controlador (pendrive/rede local).")
            print("Não envie esse arquivo ao Git nem por chat público.")
        else:
            load_config(args.arquivo)
            print("Configuração válida.")
    except ConfigError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main())
