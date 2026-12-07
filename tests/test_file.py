"""Testes funcionais de LS, GET, PUT, integridade SHA-256 e restrição de caminho."""

import unittest
from agent.main import ActionError
from agent.handlers.files import BASE_DIR, handle_ls, handle_get, handle_put


class FakeStopping:
    def is_set(self):
        return False


class FakeSession:
    """Simula a sessão de rede da Pessoa 1 para testar GET e PUT localmente."""
    def __init__(self):
        self.stopping = FakeStopping()
        self.enviados = []
        self.fila_recebimento = []

    def send_event(self, action, args):
        self.enviados.append({"acao": action, "args": args})

    def receive_event(self):
        return self.fila_recebimento.pop(0)


class TestFileHandlers(unittest.TestCase):
    def setUp(self):
        self.arq_origem = BASE_DIR / "teste_origem.txt"
        self.arq_destino = BASE_DIR / "teste_destino.txt"
        self.arq_origem.write_text("Dados importantes para testar SHA-256 e blocos!", encoding="utf-8")
        self.arq_destino.unlink(missing_ok=True)

    def tearDown(self):
        self.arq_origem.unlink(missing_ok=True)
        self.arq_destino.unlink(missing_ok=True)

    def test_ls_e_bloqueio_path_traversal(self):
        res = handle_ls({"path": "."})
        nomes = [item["nome"] for item in res["itens"]]
        self.assertIn("teste_origem.txt", nomes)

        with self.assertRaises(ActionError) as ctx:
            handle_ls({"path": "../"})
        self.assertEqual(ctx.exception.code, "ACCESS_DENIED")

    def test_get_e_put_com_integridade(self):
        sessao_get = FakeSession()
        res_get = handle_get({"path": "teste_origem.txt"}, sessao_get)
        self.assertEqual(sessao_get.enviados[0]["acao"], "FILE_META")
        self.assertEqual(sessao_get.enviados[-1]["acao"], "FILE_END")

        sessao_put = FakeSession()
        sessao_put.fila_recebimento = list(sessao_get.enviados)

        res_put = handle_put({
            "path": "teste_destino.txt",
            "size": res_get["tamanho"],
            "sha256": res_get["sha256"]
        }, sessao_put)

        self.assertEqual(res_put["sha256"], res_get["sha256"])
        self.assertTrue(self.arq_destino.exists())

    def test_put_falha_hash_incorreto(self):
        sessao_get = FakeSession()
        res_get = handle_get({"path": "teste_origem.txt"}, sessao_get)

        sessao_put = FakeSession()
        sessao_put.fila_recebimento = list(sessao_get.enviados)

        with self.assertRaises(ActionError) as ctx:
            handle_put({
                "path": "teste_destino.txt",
                "size": res_get["tamanho"],
                "sha256": "0" * 64
            }, sessao_put)
        self.assertEqual(ctx.exception.code, "INTEGRITY_ERROR")
        self.assertFalse(self.arq_destino.exists())


if __name__ == "__main__":
    unittest.main()