"""Inicialização do controlador — Pessoa 4.

Executar na raiz do projeto, no PC do operador:

    python -m controller.main --config config.json
"""

import argparse
import logging
import sys

from security.auth import ConfigError, load_config, resolve_path
from security.logging_config import log_event, setup_logging
from security.tls import TLSConfigError, client_context


def main(argv=None):
    parser = argparse.ArgumentParser(description="Controlador do trabalho de SO.")
    parser.add_argument("--config", default="config.json")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        cfg = config["controller"]
        # Falha cedo se o certificado esperado do agente não estiver no lugar.
        client_context(resolve_path(config, cfg.get("agent_cert", "certs/agent.crt")))
    except (ConfigError, TLSConfigError) as exc:
        print(f"Erro de configuração: {exc}", file=sys.stderr)
        return 1

    logger = setup_logging("controller", resolve_path(config, cfg.get("log_file", "logs/controller.log")))
    log_event(logger, "Controlador iniciado")

    import tkinter as tk
    from controller.ui import ControladorApp, SessaoControlador

    root = tk.Tk()
    ControladorApp(root, SessaoControlador(config, logger))
    try:
        root.mainloop()
    finally:
        log_event(logger, "Controlador encerrado")
        logging.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
