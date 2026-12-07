"""Inicialização manual do agente com TLS, autenticação e logs — Pessoa 4.

Executar na raiz do projeto, no PC que será controlado:

    python -m agent.iniciar_agente --config config.json

Ponto de entrada único do agente, juntando as quatro partes:
- AgentServer da Pessoa 1, com tls_wrapper e security_factory da Pessoa 4;
- EXEC, SYSINFO, LS, GET e PUT da Pessoa 2 (agent/handlers/system.py e files.py);
- mouse, teclado, aviso visível e kill switch da Pessoa 3 (agent/notice.py);
- logs/agent.log da Pessoa 4, alimentado pelos avisos do servidor.

Encerrar: botão "Encerrar demonstração", atalho Ctrl+Shift+F9 ou fechar o aviso.
Com --sem-janela (testes sem interface), o aviso vai para o console e Ctrl+C encerra.
"""

import argparse
import logging
import queue
import signal
import sys
import threading

from agent.main import AgentServer
from common.protocol import DEFAULT_PORT
from security.auth import ConfigError, load_config, make_security_factory, resolve_path
from security.logging_config import log_event, setup_logging
from security.tls import TLSConfigError, make_server_wrapper

AVISO = "Esta máquina está sob controle remoto - Trabalho de SO"


def build_handlers(logger, include_input=True):
    """Mapa ação -> handler(args, session) com o trabalho das Pessoas 2 e 3."""
    from agent.handlers.files import handle_get, handle_ls, handle_put
    from agent.handlers.system import handle_exec, handle_sysinfo

    handlers = {
        "EXEC": handle_exec,
        "SYSINFO": handle_sysinfo,
        "LS": handle_ls,
        "GET": handle_get,
        "PUT": handle_put,
    }
    if include_input:
        try:
            from agent.notice import ACOES_DE_ENTRADA
            handlers.update(ACOES_DE_ENTRADA)
        except ImportError as exc:  # ex.: Python sem Tkinter
            log_event(logger, "Ações de mouse/teclado indisponíveis", logging.WARNING,
                      erro=type(exc).__name__)
    log_event(logger, "Handlers carregados", acoes=sorted(handlers))
    return handlers


def log_notice(logger, notice):
    """Converte um aviso do AgentServer em linha de log (sem args nem tokens)."""
    kind = notice.get("kind")
    peer = notice.get("peer")
    ip = peer[0] if isinstance(peer, tuple) and peer else peer
    if kind == "connected":
        log_event(logger, "Conexão aceita (TLS estabelecido)", ip=ip)
    elif kind == "refused":
        log_event(logger, "Conexão recusada (já existe sessão ativa)", logging.WARNING, ip=ip)
    elif kind == "response":
        level = logging.INFO if notice.get("ok") else logging.WARNING
        log_event(logger, "Requisição", level, ip=ip, id=notice.get("id"),
                  acao=notice.get("action"), resultado="ok" if notice.get("ok") else "erro",
                  erro=notice.get("code"))
    elif kind == "error":
        log_event(logger, "Sessão encerrada por falha", logging.WARNING, ip=ip,
                  erro=notice.get("code"))
    elif kind == "disconnected":
        log_event(logger, "Sessão encerrada", ip=ip)
    else:
        log_event(logger, "Aviso do servidor", tipo=kind)


def consume_notices(server, logger, stop_event, on_notice=None):
    while not stop_event.is_set():
        try:
            notice = server.notices.get(timeout=0.2)
        except queue.Empty:
            continue
        log_notice(logger, notice)
        if on_notice is not None:
            on_notice(notice)


def build_server(config, logger, handlers=None):
    agent_cfg = config["agent"]
    return AgentServer(
        host=agent_cfg.get("host", "127.0.0.1"),
        port=int(agent_cfg.get("port", DEFAULT_PORT)),
        timeout=float(agent_cfg.get("timeout", 5.0)),
        handlers=handlers if handlers is not None else build_handlers(logger),
        tls_wrapper=make_server_wrapper(resolve_path(config, agent_cfg.get("cert_file", "certs/agent.crt")),
                                        resolve_path(config, agent_cfg.get("key_file", "certs/agent.key"))),
        security_factory=make_security_factory(config["token"], logger.getChild("security")),
    )


def _console_notice(notice):
    peer = notice.get("peer")
    ip = peer[0] if isinstance(peer, tuple) and peer else peer
    if notice.get("kind") == "connected":
        print(f"\n*** {AVISO} ***\n*** Controlador conectado: {ip} ***\n(Ctrl+C encerra)\n", flush=True)
    elif notice.get("kind") == "disconnected":
        print(f"Sessão com {ip} encerrada. Aguardando nova conexão...", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Agente do trabalho de SO (início manual).")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--sem-janela", action="store_true",
                        help="Sem o aviso em janela: aviso no console e Ctrl+C encerra.")
    args = parser.parse_args(argv)
    # Kill switch no console: garante que Ctrl+C funcione mesmo se SIGINT foi herdado ignorado.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        config = load_config(args.config)
        logger = setup_logging("agent", resolve_path(config, config["agent"].get("log_file", "logs/agent.log")))
        server = build_server(config, logger)
        host, port = server.start()
    except (ConfigError, TLSConfigError) as exc:
        print(f"Erro de configuração: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Não foi possível abrir a porta: {exc.strerror or type(exc).__name__}", file=sys.stderr)
        return 1
    log_event(logger, "Agente iniciado manualmente", host=host, porta=port)
    print(f"Agente ouvindo em {host}:{port} (TLS).", flush=True)
    try:
        if args.sem_janela:
            print("Ctrl+C encerra.", flush=True)
            stop_event = threading.Event()
            try:
                consume_notices(server, logger, stop_event, _console_notice)
            except KeyboardInterrupt:
                print("\nEncerrando agente (kill switch local)...", flush=True)
            finally:
                stop_event.set()
        else:
            from agent.notice import executar
            print("Aviso aberto. Encerre pelo botão ou por Ctrl+Shift+F9.", flush=True)
            executar(server, ao_receber=lambda notice: log_notice(logger, notice))
    finally:
        server.stop()
        server.wait_closed(5)
        log_event(logger, "Agente encerrado localmente")
        logging.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
