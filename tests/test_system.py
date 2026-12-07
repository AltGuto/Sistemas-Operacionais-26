"""Testes funcionais de EXEC e SYSINFO."""

import unittest
from agent.main import ActionError
from agent.handlers.system import handle_exec, handle_sysinfo


class TestSystemHandlers(unittest.TestCase):
    def test_exec_sucesso(self):
        res = handle_exec({"cmd": "echo teste_ok"})
        self.assertEqual(res["codigo_saida"], 0)
        self.assertIn("teste_ok", res["stdout"])

    def test_exec_comando_vazio(self):
        with self.assertRaises(ActionError) as ctx:
            handle_exec({"cmd": ""})
        self.assertEqual(ctx.exception.code, "INVALID_ARGS")

    def test_sysinfo(self):
        res = handle_sysinfo({})
        self.assertIn("so", res)
        self.assertIn("usuario", res)
        self.assertIn("hostname", res)
        self.assertIn("discos", res)


if __name__ == "__main__":
    unittest.main()