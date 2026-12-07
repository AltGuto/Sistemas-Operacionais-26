"""Interface Tkinter do controlador — Pessoa 4.

Duas partes:
- SessaoControlador: lógica sem Tkinter (conectar, AUTH automático, envio de
  comandos, leitura da fila inbox, logs). Testável sem janela.
- ControladorApp: janela Tkinter que chama a lógica e lê a fila com after(),
  sem recv()/join() na thread gráfica.

GET e PUT seguem o formato de eventos da Pessoa 2 (FILE_META, FILE_CHUNK,
FILE_END com transfer_id, indice, data_b64 e SHA-256):
- GET {"path": "<arquivo em transfer/ do agente>"} salva em downloads/ do
  controlador, primeiro como .part, e só renomeia depois de conferir tamanho e SHA-256;
- PUT {"local": "<arquivo neste PC>", "path": "<nome em transfer/ do agente>"}:
  "local" não é enviado ao agente; a interface calcula tamanho e SHA-256.
"""

import base64
import hashlib
import json
import logging
import queue
import time
import uuid
from pathlib import Path

from common.protocol import DEFAULT_PORT, FILE_CHUNK_SIZE
from controller.connection import Connection
from security.auth import auth_args, resolve_path
from security.logging_config import log_event
from security.tls import make_client_wrapper

try:  # Tkinter vem com o Python do Windows; a lógica funciona mesmo sem ele.
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk
except ImportError:  # pragma: no cover - ambiente sem Tk
    tk = None

ACTION_TEMPLATES = {
    "PING": {},
    "SYSINFO": {},
    "EXEC": {"cmd": "whoami"},
    "LS": {"path": "."},
    "GET": {"path": "exemplo.txt"},
    "PUT": {"local": "C:\\Users\\Yuri\\Desktop\\exemplo.txt", "path": "exemplo.txt"},
    "MOUSE_MOVE": {"x": 840, "y": 410, "abs": True},
    "MOUSE_CLICK": {"button": "left", "double": False},
    "MOUSE_SCROLL": {"dx": 0, "dy": 120},
    "KEY": {"text": "ola"},
    "CLOSE": {},
}

DESCONECTADO, CONECTANDO, AUTENTICANDO, AUTENTICADO = (
    "Desconectado", "Conectando", "Autenticando", "Autenticado")
MAX_DISPLAY_CHARS = 200_000
MAX_PUT_BYTES = 50 * 1024 * 1024  # PUT monta os blocos na memória da fila de saída


class TransferError(Exception):
    """Falha de integridade ou sequência numa transferência (mensagem segura)."""


class SessaoControlador:
    """Estado da sessão do operador. Todos os métodos rodam na thread da UI."""

    def __init__(self, config, logger=None, connection_factory=None):
        self.config = config
        self.cfg = config.get("controller", {})
        self.log = logger or logging.getLogger("controller")
        self._connection_factory = connection_factory or self._default_connection
        self.connection = None
        self.state = DESCONECTADO
        self.address = None
        self._pending = {}  # id -> (acao, instante de envio)
        self._download = None  # estado do GET em andamento

    # -- conexão ---------------------------------------------------------
    def _default_connection(self, host, port):
        wrapper = make_client_wrapper(
            resolve_path(self.config, self.cfg.get("agent_cert", "certs/agent.crt")),
            self.cfg.get("server_name", "agente-so"))
        return Connection(host, port, timeout=float(self.cfg.get("timeout", 5.0)),
                          tls_wrapper=wrapper)

    def connect(self, host, port):
        if self.state != DESCONECTADO:
            raise RuntimeError("Já existe uma sessão. Desconecte primeiro.")
        port = int(port)
        if not host or not (1 <= port <= 65535):
            raise ValueError("Endereço ou porta inválidos.")
        self.connection = self._connection_factory(host, port)
        self.address = f"{host}:{port}"
        self.state = CONECTANDO
        self._pending.clear()
        log_event(self.log, "Conectando ao agente", agente=self.address)
        self.connection.connect()

    def disconnect(self):
        if self.connection is not None:
            log_event(self.log, "Desconexão solicitada pelo operador", agente=self.address)
            self.connection.disconnect()

    @property
    def busy(self):
        return bool(self._pending)

    # -- comandos --------------------------------------------------------
    def send(self, action, args=None):
        if self.state != AUTENTICADO:
            raise RuntimeError("Sessão não autenticada.")
        if action not in ACTION_TEMPLATES:
            raise ValueError("Ação não disponível na interface.")
        if not isinstance(args, dict):
            raise ValueError("Os argumentos devem ser um objeto JSON.")
        if action == "PUT":
            return self._send_put(args)
        if action == "GET":
            self._download = {"path": args.get("path"), "meta": None}
        request_id = self.connection.request(action, args)
        self._pending[request_id] = (action, time.monotonic())
        # Para EXEC registramos o comando (decisão do grupo); demais args não vão ao log.
        extra = {"cmd": args.get("cmd")} if action == "EXEC" else {}
        log_event(self.log, "Ação enviada", agente=self.address, id=request_id, acao=action, **extra)
        return request_id

    def _download_dir(self):
        return Path(resolve_path(self.config, self.cfg.get("download_dir", "downloads")))

    def _send_put(self, args):
        local, remote = args.get("local"), args.get("path")
        if not isinstance(local, str) or not isinstance(remote, str) or not remote.strip():
            raise ValueError('PUT exige "local" (arquivo neste PC) e "path" (nome no agente).')
        source = Path(local)
        if not source.is_file():
            raise ValueError("Arquivo local não encontrado.")
        size = source.stat().st_size
        if size > MAX_PUT_BYTES:
            raise ValueError(f"Arquivo maior que {MAX_PUT_BYTES // (1024 * 1024)} MiB.")
        hasher = hashlib.sha256()
        with open(source, "rb") as handle:
            while block := handle.read(FILE_CHUNK_SIZE):
                hasher.update(block)
        digest = hasher.hexdigest()
        total = (size + FILE_CHUNK_SIZE - 1) // FILE_CHUNK_SIZE
        request_id = self.connection.request("PUT", {"path": remote, "size": size, "sha256": digest})
        self._pending[request_id] = ("PUT", time.monotonic())
        transfer_id = str(uuid.uuid4())
        self.connection.send_event("FILE_META", {"transfer_id": transfer_id, "nome": source.name,
                                                 "tamanho": size, "total_blocos": total,
                                                 "sha256": digest})
        with open(source, "rb") as handle:
            index = 0
            while block := handle.read(FILE_CHUNK_SIZE):
                self.connection.send_event("FILE_CHUNK", {
                    "transfer_id": transfer_id, "indice": index,
                    "data_b64": base64.b64encode(block).decode("ascii")})
                index += 1
        self.connection.send_event("FILE_END", {"transfer_id": transfer_id, "tamanho": size,
                                                "sha256": digest})
        log_event(self.log, "Ação enviada", agente=self.address, id=request_id, acao="PUT",
                  destino=remote, tamanho=size, sha256=digest)
        return request_id

    def _download_event(self, action, args):
        """Grava o GET em downloads/<nome>.part e valida antes de renomear."""
        state = self._download
        if state is None:
            raise TransferError("Evento de arquivo sem GET em andamento.")
        if action == "FILE_META":
            name = Path(str(args.get("nome", ""))).name
            if not name or name in (".", ".."):
                raise TransferError("Nome de arquivo inválido no FILE_META.")
            if not isinstance(args.get("tamanho"), int) or not isinstance(args.get("sha256"), str):
                raise TransferError("FILE_META incompleto.")
            folder = self._download_dir()
            folder.mkdir(parents=True, exist_ok=True)
            part = folder / f"{name}.{uuid.uuid4().hex[:8]}.part"
            state.update(meta=args, name=name, part=part, handle=open(part, "wb"),
                         hasher=hashlib.sha256(), received=0, index=0)
            return None
        if state.get("meta") is None or args.get("transfer_id") != state["meta"].get("transfer_id"):
            raise TransferError("transfer_id inesperado.")
        if action == "FILE_CHUNK":
            if args.get("indice") != state["index"]:
                raise TransferError("Bloco fora de ordem.")
            try:
                data = base64.b64decode(args.get("data_b64", ""), validate=True)
            except (ValueError, TypeError):
                raise TransferError("Bloco Base64 inválido.") from None
            state["handle"].write(data)
            state["hasher"].update(data)
            state["received"] += len(data)
            state["index"] += 1
            return None
        # FILE_END
        state["handle"].close()
        digest = state["hasher"].hexdigest()
        meta = state["meta"]
        if state["received"] != meta["tamanho"] or digest != meta["sha256"] or \
                args.get("sha256") != digest:
            raise TransferError("Tamanho ou SHA-256 não confere.")
        final = state["part"].parent / state["name"]
        counter = 1
        while final.exists():
            final = state["part"].parent / f"{Path(state['name']).stem} ({counter}){Path(state['name']).suffix}"
            counter += 1
        state["part"].replace(final)
        self._download = None
        log_event(self.log, "GET salvo", arquivo=final.name, tamanho=state["received"], sha256=digest)
        return f"Arquivo salvo em {final} (SHA-256 conferido)."

    def _abort_download(self):
        state, self._download = self._download, None
        if state and state.get("handle"):
            state["handle"].close()
            state["part"].unlink(missing_ok=True)

    def _send_auth(self):
        request_id = self.connection.request("AUTH", auth_args(self.config))
        self._pending[request_id] = ("AUTH", time.monotonic())
        self.state = AUTENTICANDO
        log_event(self.log, "AUTH enviado dentro do TLS", agente=self.address, id=request_id)

    # -- fila de entrada -------------------------------------------------
    def poll(self, limit=50):
        """Processa até `limit` itens da inbox. Retorna linhas para exibir."""
        lines = []
        if self.connection is None:
            return lines
        for _ in range(limit):
            if self.connection is None:  # "disconnected" já processado
                break
            try:
                item = self.connection.inbox.get_nowait()
            except queue.Empty:
                break
            lines.extend(self._handle(item))
        return lines

    def _handle(self, item):
        kind = item.get("kind")
        if kind == "connected":
            log_event(self.log, "Sessão iniciada (TLS e certificado validados)", agente=self.address)
            out = [("info", f"Conectado a {self.address}. Certificado do agente validado.")]
            try:
                self._send_auth()
                out.append(("info", "Autenticando..."))
            except Exception as exc:
                log_event(self.log, "Falha ao enviar AUTH", logging.ERROR, erro=type(exc).__name__)
                out.append(("erro", "Não foi possível enviar AUTH."))
                self.disconnect()
            return out
        if kind == "response":
            return self._handle_response(item["message"])
        if kind == "event":
            message = item["message"]
            args = message.get("args", {})
            resumo = {k: v for k, v in args.items() if k != "data_b64"}
            if "data_b64" in args:
                resumo["data_b64"] = f"<{len(args['data_b64'])} caracteres>"
            log_event(self.log, "Evento recebido", acao=message.get("acao"),
                      transfer_id=args.get("transfer_id"), indice=args.get("indice"))
            out = []
            if message.get("acao") != "FILE_CHUNK":
                out.append(("evento", f"{message.get('acao')} {json.dumps(resumo, ensure_ascii=False)}"))
            try:
                saved = self._download_event(message.get("acao"), args)
            except (TransferError, OSError) as exc:
                self._abort_download()
                log_event(self.log, "GET recusado", logging.WARNING, erro=str(exc))
                out.append(("erro", f"Download descartado: {exc}"))
                return out
            if saved:
                out.append(("ok", saved))
            return out
        if kind == "error":
            self._abort_download()
            self._pending.pop(item.get("id"), None)
            log_event(self.log, "Falha de comunicação", logging.WARNING, agente=self.address,
                      id=item.get("id"), erro=item.get("code"))
            return [("erro", f"{item.get('message')} ({item.get('code')})")]
        if kind == "disconnected":
            log_event(self.log, "Sessão encerrada", agente=self.address)
            self._abort_download()
            self.state = DESCONECTADO
            self._pending.clear()
            self.connection = None
            return [("info", "Desconectado.")]
        return []

    def _handle_response(self, message):
        args = message["args"]
        action = message["acao"]
        sent = self._pending.pop(message["id"], (action, None))[1]
        elapsed = f"{(time.monotonic() - sent) * 1000:.0f} ms" if sent else "?"
        if action == "AUTH":
            if args["ok"]:
                self.state = AUTENTICADO
                log_event(self.log, "AUTH aceito", agente=self.address, id=message["id"])
                return [("ok", "Autenticado. Comandos liberados.")]
            log_event(self.log, "AUTH recusado", logging.WARNING, agente=self.address,
                      id=message["id"], erro=args["erro"]["codigo"])
            return [("erro", "Autenticação recusada pelo agente (token incorreto?).")]
        if args["ok"]:
            log_event(self.log, "Resposta", id=message["id"], acao=action, resultado="ok", tempo=elapsed)
            body = json.dumps(args["resultado"], indent=2, ensure_ascii=False)
            if len(body) > MAX_DISPLAY_CHARS:
                body = body[:MAX_DISPLAY_CHARS] + "\n... (resposta truncada na tela)"
            return [("ok", f"{action} ✓ ({elapsed})\n{body}")]
        if action == "GET":
            self._abort_download()
        erro = args["erro"]
        log_event(self.log, "Resposta", logging.WARNING, id=message["id"], acao=action,
                  resultado="erro", erro=erro["codigo"])
        return [("erro", f"{action} ✗ {erro['codigo']}: {erro['mensagem']}")]


# ---------------------------------------------------------------------------
# Janela
# ---------------------------------------------------------------------------

class ControladorApp:
    POLL_MS = 50
    COLORS = {DESCONECTADO: "#9a3b3b", CONECTANDO: "#9a6b00", AUTENTICANDO: "#9a6b00",
              AUTENTICADO: "#1f7a3a"}

    def __init__(self, root, sessao):
        if tk is None:
            raise RuntimeError("Tkinter não está disponível neste Python.")
        self.root = root
        self.sessao = sessao
        cfg = sessao.cfg
        root.title("Controlador - Administração Remota (Trabalho de SO)")
        root.geometry("820x600")
        root.minsize(640, 460)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        top = ttk.Frame(root, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="Agente:").pack(side="left")
        self.host_var = tk.StringVar(value=cfg.get("host", "127.0.0.1"))
        ttk.Entry(top, textvariable=self.host_var, width=18).pack(side="left", padx=4)
        ttk.Label(top, text="Porta:").pack(side="left")
        self.port_var = tk.StringVar(value=str(cfg.get("port", DEFAULT_PORT)))
        ttk.Entry(top, textvariable=self.port_var, width=6).pack(side="left", padx=4)
        self.btn_connect = ttk.Button(top, text="Conectar", command=self.on_connect)
        self.btn_connect.pack(side="left", padx=4)
        self.btn_disconnect = ttk.Button(top, text="Desconectar", command=self.on_disconnect)
        self.btn_disconnect.pack(side="left")
        self.status = tk.Label(top, text=DESCONECTADO, fg="white", padx=10, pady=2,
                               font=("Segoe UI", 10, "bold"))
        self.status.pack(side="right")

        cmd = ttk.LabelFrame(root, text="Comando", padding=8)
        cmd.pack(fill="x", padx=8)
        ttk.Label(cmd, text="Ação:").grid(row=0, column=0, sticky="w")
        self.action_var = tk.StringVar(value="PING")
        combo = ttk.Combobox(cmd, textvariable=self.action_var, values=list(ACTION_TEMPLATES),
                             state="readonly", width=16)
        combo.grid(row=0, column=1, sticky="w", padx=4)
        combo.bind("<<ComboboxSelected>>", lambda _e: self._fill_template())
        ttk.Label(cmd, text="Argumentos (JSON):").grid(row=0, column=2, sticky="w", padx=(12, 0))
        self.args_var = tk.StringVar(value="{}")
        args_entry = ttk.Entry(cmd, textvariable=self.args_var)
        args_entry.grid(row=0, column=3, sticky="ew", padx=4)
        args_entry.bind("<Return>", lambda _e: self.on_send())
        self.btn_send = ttk.Button(cmd, text="Enviar", command=self.on_send)
        self.btn_send.grid(row=0, column=4)
        self.btn_file = ttk.Button(cmd, text="Arquivo…", command=self.on_choose_file)
        self.btn_file.grid(row=0, column=5, padx=(4, 0))
        cmd.columnconfigure(3, weight=1)

        out = ttk.LabelFrame(root, text="Respostas", padding=8)
        out.pack(fill="both", expand=True, padx=8, pady=8)
        self.output = scrolledtext.ScrolledText(out, wrap="word", state="disabled",
                                                font=("Consolas", 10))
        self.output.pack(fill="both", expand=True)
        for tag, color in (("ok", "#1f7a3a"), ("erro", "#b00020"), ("info", "#555555"),
                           ("evento", "#3b5b9a")):
            self.output.tag_configure(tag, foreground=color)
        ttk.Button(out, text="Limpar", command=self._clear).pack(anchor="e", pady=(4, 0))

        self._refresh()
        self.root.after(self.POLL_MS, self._poll)

    # -- ações da UI -----------------------------------------------------
    def _fill_template(self):
        self.args_var.set(json.dumps(ACTION_TEMPLATES[self.action_var.get()], ensure_ascii=False))

    def on_choose_file(self):
        path = filedialog.askopenfilename(title="Arquivo para enviar (PUT)")
        if path:
            self.action_var.set("PUT")
            self.args_var.set(json.dumps({"local": path, "path": Path(path).name}, ensure_ascii=False))

    def on_connect(self):
        try:
            self.sessao.connect(self.host_var.get().strip(), self.port_var.get().strip())
        except (ValueError, RuntimeError) as exc:
            messagebox.showerror("Conectar", str(exc))
        except Exception as exc:  # ex.: certificado esperado ausente
            messagebox.showerror("Conectar", f"Configuração TLS inválida: {exc}")
        self._refresh()

    def on_disconnect(self):
        self.sessao.disconnect()
        self._refresh()

    def on_send(self):
        try:
            args = json.loads(self.args_var.get() or "{}")
            request_id = self.sessao.send(self.action_var.get(), args)
        except json.JSONDecodeError:
            messagebox.showerror("Enviar", "Argumentos não são um JSON válido.")
            return
        except (ValueError, RuntimeError) as exc:
            messagebox.showerror("Enviar", str(exc))
            return
        self._write("info", f"→ {self.action_var.get()} {self.args_var.get()}  (id {request_id[:8]})")
        self._refresh()

    def on_close(self):
        self.sessao.disconnect()
        self.root.destroy()

    # -- atualização -----------------------------------------------------
    def _poll(self):
        for tag, text in self.sessao.poll():
            self._write(tag, text)
        self._refresh()
        self.root.after(self.POLL_MS, self._poll)

    def _refresh(self):
        state = self.sessao.state
        label = state if state == DESCONECTADO else f"{state} - {self.sessao.address}"
        self.status.configure(text=label, bg=self.COLORS[state])
        self.btn_connect.configure(state="normal" if state == DESCONECTADO else "disabled")
        self.btn_disconnect.configure(state="disabled" if state == DESCONECTADO else "normal")
        can_send = state == AUTENTICADO and not self.sessao.busy
        self.btn_send.configure(state="normal" if can_send else "disabled")

    def _write(self, tag, text):
        stamp = time.strftime("%H:%M:%S")
        self.output.configure(state="normal")
        self.output.insert("end", f"[{stamp}] {text}\n", tag)
        self.output.see("end")
        self.output.configure(state="disabled")

    def _clear(self):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
