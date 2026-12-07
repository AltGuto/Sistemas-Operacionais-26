"""Configuração comum de logs do agente e do controlador — Pessoa 4.

- logs/agent.log: conexões aceitas/recusadas, IP do controlador, id, ação,
  resultado, erro e metadados de transferência.
- logs/controller.log: endereço do agente, início/fim de sessão, ação enviada,
  id, resultado e falhas de comunicação.

Nunca gravar tokens, chaves privadas, conteúdo Base64 de arquivos/imagens ou
segredos de configuração. `log_event` remove essas chaves e limita textos longos.

Uso pelos módulos dos colegas (depois de setup_logging ter sido chamado no main):

    from security.logging_config import get_logger, log_event
    log = get_logger("files")              # vira "agent.files" no agent.log
    log_event(log, "PUT concluido", path="entrada.txt", size=123, sha256="...")
"""

import logging
import logging.handlers
import time
from pathlib import Path

LOG_FORMAT = "%(asctime)s %(levelname)-7s [%(name)s] %(message)s"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
MAX_VALUE_CHARS = 300

# Comparação em minúsculas; qualquer chave que contenha um destes termos é omitida.
SENSITIVE_KEY_PARTS = (
    "token", "senha", "password", "secret", "segredo", "private", "privada",
    "chave", "key", "data_b64", "b64", "base64", "conteudo", "content",
)

_COMPONENTS = {"agent", "controller"}


class _UTCFormatter(logging.Formatter):
    converter = time.gmtime


def setup_logging(component, log_file=None, *, level=logging.INFO, console=False):
    """Configura o logger raiz do componente ("agent" ou "controller").

    Idempotente: chamar de novo troca os handlers em vez de duplicá-los.
    """
    if component not in _COMPONENTS:
        raise ValueError("component deve ser 'agent' ou 'controller'.")
    log_file = Path(log_file or f"logs/{component}.log")
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(component)
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    formatter = _UTCFormatter(LOG_FORMAT, DATE_FORMAT)
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    if console:
        stream = logging.StreamHandler()
        stream.setFormatter(formatter)
        logger.addHandler(stream)
    return logger


def get_logger(name, component="agent"):
    """Logger filho, por exemplo get_logger("files") -> "agent.files"."""
    if component not in _COMPONENTS:
        raise ValueError("component deve ser 'agent' ou 'controller'.")
    return logging.getLogger(f"{component}.{name}")


def _is_sensitive(key):
    lowered = str(key).lower()
    return any(part in lowered for part in SENSITIVE_KEY_PARTS)


def _clean_value(value):
    if isinstance(value, dict):
        return {k: ("<omitido>" if _is_sensitive(k) else _clean_value(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean_value(v) for v in value[:20]]
    text = value if isinstance(value, str) else repr(value) if not isinstance(
        value, (int, float, bool, type(None))) else value
    if isinstance(text, str):
        text = text.replace("\r", "\\r").replace("\n", "\\n")
        if len(text) > MAX_VALUE_CHARS:
            text = text[:MAX_VALUE_CHARS] + f"...(+{len(text) - MAX_VALUE_CHARS} caracteres)"
    return text


def sanitize(fields):
    """Remove campos sensíveis e limita valores longos (para logs)."""
    return {k: ("<omitido>" if _is_sensitive(k) else _clean_value(v)) for k, v in fields.items()}


def log_event(logger, event, level=logging.INFO, **fields):
    """Registra 'evento | chave=valor ...' já sanitizado."""
    clean = sanitize(fields)
    detail = " ".join(f"{k}={v!r}" if isinstance(v, str) else f"{k}={v}"
                      for k, v in clean.items())
    logger.log(level, f"{event} | {detail}" if detail else event)
