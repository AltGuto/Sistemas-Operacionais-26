"""Testes da Pessoa 4: TLS real, autenticação, logs, configuração e lógica da UI.

Executar na raiz:  python -X utf8 -m unittest discover -s tests -v
Exige o pacote cryptography (só para gerar certificados temporários de teste).
Usa apenas 127.0.0.1 e portas efêmeras; nenhum segredo real é usado.
"""

import json
import logging
import queue
import secrets
import shutil
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path

from agent.iniciar_agente import build_handlers, consume_notices
from agent.main import AgentServer
from common import protocol as p
from controller.connection import Connection
from controller.ui import AUTENTICADO, AUTENTICANDO, DESCONECTADO, SessaoControlador
from security import auth, tls
from security.logging_config import get_logger, log_event, sanitize, setup_logging

try:
    import cryptography  # noqa: F401
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

NAME = "agente-so"


def wait_for(inbox, kind, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            item = inbox.get(timeout=0.05)
        except queue.Empty:
            continue
        if item["kind"] == kind:
            return item
    raise AssertionError(f"Aviso {kind} não recebido")


@unittest.skipUnless(HAS_CRYPTO, "pip install cryptography para gerar certificados de teste")
class TLSAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="p4-tests-"))
        cls.cert, cls.key = tls.generate_certificate(cls.tmp / "ok", NAME)
        cls.other_cert, _ = tls.generate_certificate(cls.tmp / "outro", NAME)
        cls.token = secrets.token_urlsafe(32)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.log_path = self.tmp / f"{self._testMethodName}.log"
        self.logger = setup_logging("agent", self.log_path)
        self.servers, self.clients = [], []
        self.calls = []

    def tearDown(self):
        for client in self.clients:
            client.disconnect()
            self.assertTrue(client.wait_closed(3))
        for server in self.servers:
            server.stop()
            self.assertTrue(server.wait_closed(3))
        for handler in list(self.logger.handlers):
            handler.close()
            self.logger.removeHandler(handler)

    def server(self, token=None):
        def sysinfo(args, session):
            self.calls.append("SYSINFO")
            return {"hostname": "PC-TESTE"}

        server = AgentServer(
            host="127.0.0.1", port=0, timeout=2.0, handlers={"SYSINFO": sysinfo},
            tls_wrapper=tls.make_server_wrapper(self.cert, self.key),
            security_factory=auth.make_security_factory(token or self.token, self.logger,
                                                         failure_delay=0))
        server.start()
        self.servers.append(server)
        return server

    def client(self, server, cert=None, name=NAME):
        client = Connection(*server.address, timeout=2.0,
                            tls_wrapper=tls.make_client_wrapper(cert or self.cert, name))
        client.connect()
        self.clients.append(client)
        return client

    def request(self, client, action, args=None):
        request_id = client.request(action, args or {})
        item = wait_for(client.inbox, "response")
        self.assertEqual(item["message"]["id"], request_id)
        return item["message"]["args"]

    # -- fluxo completo -------------------------------------------------
    def test_correct_token_unlocks_functional_actions(self):
        client = self.client(self.server())
        wait_for(client.inbox, "connected")
        self.assertTrue(self.request(client, "AUTH", {"token": self.token})["ok"])
        result = self.request(client, "SYSINFO")
        self.assertEqual(result["resultado"], {"hostname": "PC-TESTE"})
        self.assertEqual(self.calls, ["SYSINFO"])

    def test_auth_answered_quickly_over_real_tls(self):
        # Regressão: tickets de sessão TLS 1.3 faziam o 1º pedido esperar o timeout.
        client = self.client(self.server())
        wait_for(client.inbox, "connected")
        start = time.monotonic()
        self.assertTrue(self.request(client, "AUTH", {"token": self.token})["ok"])
        self.assertLess(time.monotonic() - start, 1.0)

    def test_wrong_token_rejected_and_connection_closed(self):
        client = self.client(self.server())
        wait_for(client.inbox, "connected")
        result = self.request(client, "AUTH", {"token": "x" * 43})
        self.assertEqual(result["erro"]["codigo"], "AUTH_FAILED")
        wait_for(client.inbox, "disconnected")
        self.assertEqual(self.calls, [])

    def test_missing_or_extra_auth_fields_rejected(self):
        for args in ({}, {"token": self.token, "extra": 1}, {"senha": self.token}, {"token": 123}):
            with self.subTest(args=list(args)):
                client = self.client(self.server())
                wait_for(client.inbox, "connected")
                self.assertEqual(self.request(client, "AUTH", args)["erro"]["codigo"], "AUTH_FAILED")
                wait_for(client.inbox, "disconnected")

    def test_functional_action_without_auth_refused_by_agent(self):
        server = self.server()
        ctx = tls.client_context(self.cert)
        raw = socket.create_connection(server.address, 2)
        with ctx.wrap_socket(raw, server_hostname=NAME) as sock:
            request = p.new_message("SYSINFO")
            p.send_message(sock, request)
            response = p.recv_message(sock, deadline=time.monotonic() + 2)
        self.assertEqual(response["args"]["erro"]["codigo"], "NOT_AUTHORIZED")
        self.assertEqual(self.calls, [])

    def test_client_refuses_functional_action_before_auth(self):
        client = self.client(self.server())
        wait_for(client.inbox, "connected")
        client.request("SYSINFO")
        self.assertEqual(wait_for(client.inbox, "error")["code"], "ProtocolError")
        self.assertEqual(self.calls, [])

    def test_second_auth_attempt_is_refused(self):
        security = auth.TokenSecurity(self.token, ("127.0.0.1", 1), self.logger, failure_delay=0)
        self.assertFalse(security.authenticate({"token": "errado" * 8}))
        self.assertFalse(security.authenticate({"token": self.token}))
        self.assertFalse(security.is_authorized())

    def test_close_revokes_authorization(self):
        security = auth.TokenSecurity(self.token, None, self.logger, failure_delay=0)
        self.assertTrue(security.authenticate({"token": self.token}))
        security.close()
        self.assertFalse(security.is_authorized())

    # -- GET/PUT ponta a ponta (Pessoa 2 + interface da Pessoa 4) -------
    def _sessao_real(self, server, download_dir):
        config = {"token": self.token, "controller": {
            "agent_cert": self.cert, "server_name": NAME, "timeout": 2.0,
            "download_dir": str(download_dir)}}
        sessao = SessaoControlador(config, logging.getLogger("controller.test"))
        sessao.connect(*server.address)
        deadline = time.monotonic() + 5
        while sessao.state != AUTENTICADO and time.monotonic() < deadline:
            sessao.poll()
            time.sleep(0.02)
        self.assertEqual(sessao.state, AUTENTICADO)
        return sessao

    def _wait_idle(self, sessao, timeout=10):
        lines = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            lines += sessao.poll()
            if not sessao.busy:
                return lines
            time.sleep(0.02)
        raise AssertionError("Transferência não terminou")

    def test_put_then_get_round_trip_with_integrity(self):
        from agent.handlers import files
        server = AgentServer(host="127.0.0.1", port=0, timeout=2.0,
                             handlers=build_handlers(self.logger, include_input=False),
                             tls_wrapper=tls.make_server_wrapper(self.cert, self.key),
                             security_factory=auth.make_security_factory(self.token, self.logger,
                                                                          failure_delay=0))
        server.start()
        self.servers.append(server)
        name = f"teste-p4-{secrets.token_hex(4)}.bin"
        local = self.tmp / name
        payload = secrets.token_bytes(300_000)  # 3 blocos de 128 KiB
        local.write_bytes(payload)
        downloads = self.tmp / "downloads"
        sessao = self._sessao_real(server, downloads)
        try:
            sessao.send("PUT", {"local": str(local), "path": name})
            lines = self._wait_idle(sessao)
            self.assertTrue(any("PUT ✓" in text for _, text in lines), lines)
            self.assertEqual((files.BASE_DIR / name).read_bytes(), payload)
            sessao.send("GET", {"path": name})
            lines = self._wait_idle(sessao)
            self.assertTrue(any("SHA-256 conferido" in text for _, text in lines), lines)
            self.assertEqual((downloads / name).read_bytes(), payload)
            self.assertEqual(list(downloads.glob("*.part")), [])
        finally:
            sessao.disconnect()
            (files.BASE_DIR / name).unlink(missing_ok=True)

    # -- certificado ----------------------------------------------------
    def test_unexpected_certificate_rejected(self):
        client = self.client(self.server(), cert=self.other_cert)
        error = wait_for(client.inbox, "error")
        self.assertEqual(error["code"], "SSLCertVerificationError")

    def test_wrong_server_name_rejected(self):
        client = self.client(self.server(), name="outro-nome")
        self.assertEqual(wait_for(client.inbox, "error")["code"], "SSLCertVerificationError")

    def test_plaintext_client_cannot_talk_to_agent(self):
        server = self.server()
        with socket.create_connection(server.address, 2) as sock:
            p.send_message(sock, p.new_message("AUTH", {"token": self.token}))
            sock.settimeout(2)
            data = b""
            try:
                data = sock.recv(4096)
            except (ConnectionError, TimeoutError):
                pass
        # O servidor espera handshake TLS: não há resposta JSON (só alerta TLS ou fechamento).
        self.assertFalse(data.startswith(b"\x00"))
        self.assertEqual(self.calls, [])

    def test_client_context_requires_validation(self):
        ctx = tls.client_context(self.cert)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_certificate_generation_does_not_overwrite(self):
        with self.assertRaises(tls.TLSConfigError):
            tls.generate_certificate(self.tmp / "ok", NAME)

    def test_missing_certificate_is_config_error(self):
        with self.assertRaises(tls.TLSConfigError):
            tls.make_client_wrapper(self.tmp / "nao-existe.crt")

    # -- logs -----------------------------------------------------------
    def test_logs_record_session_without_secrets(self):
        server = self.server()
        stop = threading.Event()
        consumer = threading.Thread(target=consume_notices, args=(server, self.logger, stop))
        consumer.start()
        try:
            client = self.client(server)
            wait_for(client.inbox, "connected")
            self.request(client, "AUTH", {"token": self.token})
            self.request(client, "SYSINFO")
            self.request(client, "CLOSE")
            wait_for(client.inbox, "disconnected")
            time.sleep(0.5)
        finally:
            stop.set()
            consumer.join(3)
        for handler in self.logger.handlers:
            handler.flush()
        content = self.log_path.read_text(encoding="utf-8")
        self.assertIn("AUTH aceito", content)
        self.assertIn("Conexão aceita", content)
        self.assertIn("acao='SYSINFO'", content)
        self.assertIn("127.0.0.1", content)
        self.assertNotIn(self.token, content)
        self.assertNotIn(Path(self.key).read_text(encoding="ascii").splitlines()[1], content)

    def test_failed_auth_logged_without_token(self):
        wrong = "w" * 43
        client = self.client(self.server())
        wait_for(client.inbox, "connected")
        self.request(client, "AUTH", {"token": wrong})
        wait_for(client.inbox, "disconnected")
        for handler in self.logger.handlers:
            handler.flush()
        content = self.log_path.read_text(encoding="utf-8")
        self.assertIn("AUTH recusado", content)
        self.assertNotIn(wrong, content)
        self.assertNotIn(self.token, content)


class LoggingAndConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p4-cfg-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sanitize_removes_sensitive_fields_and_truncates(self):
        clean = sanitize({"token": "abc", "data_b64": "QUJD", "chave_privada": "x",
                          "args": {"token": "abc", "cmd": "dir"}, "saida": "a" * 1000})
        self.assertEqual(clean["token"], "<omitido>")
        self.assertEqual(clean["data_b64"], "<omitido>")
        self.assertEqual(clean["chave_privada"], "<omitido>")
        self.assertEqual(clean["args"], {"token": "<omitido>", "cmd": "dir"})
        self.assertLess(len(clean["saida"]), 400)

    def test_log_event_never_writes_token(self):
        logger = setup_logging("controller", self.tmp / "c.log")
        log_event(logger, "teste", token="SEGREDO-123", acao="PING", texto="linha1\nlinha2")
        get_logger("ui", "controller").info("filho")
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)
        content = (self.tmp / "c.log").read_text(encoding="utf-8")
        self.assertNotIn("SEGREDO-123", content)
        self.assertIn("acao='PING'", content)
        self.assertIn("[controller.ui] filho", content)
        self.assertEqual(content.count("\n"), 2)  # quebra de linha escapada

    def test_generate_and_load_config(self):
        example = Path(__file__).resolve().parent.parent / "config.example.json"
        path = auth.generate_config(self.tmp / "config.json", example)
        config = auth.load_config(path)
        self.assertGreaterEqual(len(config["token"]), auth.MIN_TOKEN_LENGTH)
        self.assertNotIn("_comentario", json.loads(Path(path).read_text(encoding="utf-8")))
        self.assertTrue(auth.resolve_path(config, "certs/agent.crt").startswith(str(self.tmp)))
        with self.assertRaises(auth.ConfigError):
            auth.generate_config(self.tmp / "config.json", example)

    def test_example_config_is_rejected_as_real_config(self):
        example = Path(__file__).resolve().parent.parent / "config.example.json"
        with self.assertRaises(auth.ConfigError):
            auth.load_config(example)

    def test_invalid_configs(self):
        with self.assertRaises(auth.ConfigError):
            auth.load_config(self.tmp / "nao-existe.json")
        bad = self.tmp / "bad.json"
        for content in ("{", "[]", json.dumps({"token": "curto"}), json.dumps({})):
            bad.write_text(content, encoding="utf-8")
            with self.subTest(content=content[:10]), self.assertRaises(auth.ConfigError):
                auth.load_config(bad)

    def test_config_error_message_never_contains_token(self):
        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps({"token": "segredo-curto"}), encoding="utf-8")
        with self.assertRaises(auth.ConfigError) as ctx:
            auth.load_config(bad)
        self.assertNotIn("segredo-curto", str(ctx.exception))

    def test_build_handlers_maps_all_actions(self):
        handlers = build_handlers(logging.getLogger("agent.test"))
        for action in ("EXEC", "SYSINFO", "LS", "GET", "PUT"):
            self.assertIn(action, handlers)
        try:
            import tkinter  # noqa: F401
        except ImportError:
            return  # sem Tk, as ações de entrada ficam de fora (registrado em log)
        for action in ("MOUSE_MOVE", "MOUSE_CLICK", "MOUSE_SCROLL", "KEY"):
            self.assertIn(action, handlers)


class FakeConnection:
    def __init__(self):
        self.inbox = queue.Queue()
        self.sent = []
        self.connected = False
        self.disconnected = False

    def connect(self):
        self.connected = True

    def disconnect(self):
        self.disconnected = True

    def request(self, action, args=None):
        message = p.new_message(action, args)
        self.sent.append(message)
        return message["id"]

    def reply(self, ok=True, result=None, code="AUTH_FAILED"):
        request = self.sent[-1]
        response = p.success_response(request, result) if ok else p.error_response(request, code, "x")
        self.inbox.put({"kind": "response", "message": response})


class ControllerUILogicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p4-ui-"))
        self.logger = setup_logging("controller", self.tmp / "controller.log")
        self.token = secrets.token_urlsafe(32)
        self.fake = FakeConnection()
        self.sessao = SessaoControlador({"token": self.token, "controller": {}}, self.logger,
                                        connection_factory=lambda host, port: self.fake)

    def tearDown(self):
        for handler in list(self.logger.handlers):
            handler.close()
            self.logger.removeHandler(handler)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_auth_sent_automatically_then_commands_unlocked(self):
        self.sessao.connect("127.0.0.1", 5000)
        with self.assertRaises(RuntimeError):
            self.sessao.send("PING", {})
        self.fake.inbox.put({"kind": "connected"})
        self.sessao.poll()
        self.assertEqual(self.sessao.state, AUTENTICANDO)
        self.assertEqual(self.fake.sent[-1]["acao"], "AUTH")
        self.assertEqual(self.fake.sent[-1]["args"], {"token": self.token})
        self.fake.reply(True, {"authenticated": True})
        self.sessao.poll()
        self.assertEqual(self.sessao.state, AUTENTICADO)
        self.sessao.send("EXEC", {"cmd": "whoami"})
        self.assertTrue(self.sessao.busy)
        self.fake.reply(True, {"stdout": "pc\\aluno", "stderr": "", "codigo_saida": 0})
        lines = self.sessao.poll()
        self.assertFalse(self.sessao.busy)
        self.assertIn("EXEC ✓", lines[0][1])

    def test_auth_failure_and_disconnect(self):
        self.sessao.connect("127.0.0.1", 5000)
        self.fake.inbox.put({"kind": "connected"})
        self.sessao.poll()
        self.fake.reply(False)
        self.fake.inbox.put({"kind": "disconnected"})
        lines = self.sessao.poll()
        self.assertEqual(self.sessao.state, DESCONECTADO)
        self.assertTrue(any("recusada" in text for _, text in lines))

    def test_invalid_input_rejected(self):
        with self.assertRaises(ValueError):
            self.sessao.connect("127.0.0.1", 70000)
        self.sessao.connect("127.0.0.1", 5000)
        self.fake.inbox.put({"kind": "connected"})
        self.sessao.poll()
        self.fake.reply(True, {})
        self.sessao.poll()
        with self.assertRaises(ValueError):
            self.sessao.send("FORMAT_C", {})
        with self.assertRaises(ValueError):
            self.sessao.send("PING", [])

    def _autenticar(self):
        self.sessao.connect("127.0.0.1", 5000)
        self.fake.inbox.put({"kind": "connected"})
        self.sessao.poll()
        self.fake.reply(True, {})
        self.sessao.poll()

    def test_corrupted_download_is_discarded(self):
        self.sessao.cfg["download_dir"] = str(self.tmp / "dl")
        self._autenticar()
        self.sessao.send("GET", {"path": "a.txt"})
        ev = lambda acao, args: {"kind": "event", "message": p.new_message(acao, args, kind="evento")}
        self.fake.inbox.put(ev("FILE_META", {"transfer_id": "t", "nome": "../../a.txt", "tamanho": 3,
                                             "total_blocos": 1, "sha256": "0" * 64}))
        self.fake.inbox.put(ev("FILE_CHUNK", {"transfer_id": "t", "indice": 0, "data_b64": "QUJD"}))
        self.fake.inbox.put(ev("FILE_END", {"transfer_id": "t", "tamanho": 3, "sha256": "0" * 64}))
        lines = self.sessao.poll()
        self.assertTrue(any("descartado" in text for _, text in lines))
        folder = self.tmp / "dl"
        self.assertEqual([f.name for f in folder.iterdir()], [])  # nem final nem .part

    def test_put_requires_existing_local_file(self):
        self._autenticar()
        with self.assertRaises(ValueError):
            self.sessao.send("PUT", {"local": str(self.tmp / "nao-existe"), "path": "x"})
        with self.assertRaises(ValueError):
            self.sessao.send("PUT", {"path": "x"})

    def test_controller_log_has_actions_but_no_token(self):
        self.sessao.connect("10.0.0.5", 5000)
        self.fake.inbox.put({"kind": "connected"})
        self.sessao.poll()
        self.fake.reply(True, {})
        self.sessao.poll()
        self.sessao.send("SYSINFO", {})
        self.fake.reply(False, code="HANDLER_ERROR")
        self.sessao.poll()
        self.fake.inbox.put({"kind": "event", "message": p.new_message(
            "FILE_CHUNK", {"transfer_id": "t1", "indice": 0, "data_b64": "QUJD" * 100}, kind="evento")})
        lines = self.sessao.poll()
        self.assertNotIn("QUJD", lines[0][1])
        for handler in self.logger.handlers:
            handler.flush()
        content = (self.tmp / "controller.log").read_text(encoding="utf-8")
        self.assertIn("10.0.0.5:5000", content)
        self.assertIn("acao='SYSINFO'", content)
        self.assertIn("HANDLER_ERROR", content)
        self.assertNotIn(self.token, content)
        self.assertNotIn("QUJD", content)


if __name__ == "__main__":
    unittest.main()
