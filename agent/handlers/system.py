"""Handlers de sistema da Pessoa 2: EXEC e SYSINFO."""

import os
import platform
import shutil
import subprocess
from agent.main import ActionError


def handle_exec(args: dict, session=None) -> dict:
    cmd = args.get("cmd")
    if not isinstance(cmd, str) or not cmd.strip():
        raise ActionError("INVALID_ARGS", "O argumento 'cmd' deve ser uma string não vazia.")

    try:
        processo = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30
        )
        return {
            "stdout": processo.stdout,
            "stderr": processo.stderr,
            "codigo_saida": processo.returncode
        }
    except subprocess.TimeoutExpired:
        raise ActionError("TIMEOUT", "O comando excedeu o tempo limite de 30 segundos.")
    except Exception as exc:
        raise ActionError("EXEC_ERROR", f"Falha ao executar comando: {exc}")


def handle_sysinfo(args: dict, session=None) -> dict:
    if args:
        raise ActionError("INVALID_ARGS", "SYSINFO não aceita argumentos.")

    try:
        try:
            usuario = os.getlogin()
        except OSError:
            usuario = os.environ.get("USERNAME", "desconhecido")

        discos = []
        for letra in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = f"{letra}:\\"
            if os.path.exists(drive):
                uso = shutil.disk_usage(drive)
                discos.append({
                    "unidade": drive,
                    "total_gb": round(uso.total / (1024 ** 3), 2),
                    "livre_gb": round(uso.free / (1024 ** 3), 2),
                })

        return {
            "so": f"{platform.system()} {platform.release()} ({platform.version()})",
            "usuario": usuario,
            "hostname": platform.node(),
            "arquitetura": platform.machine(),
            "cpu_nucleos": os.cpu_count(),
            "discos": discos,
        }
    except Exception as exc:
        raise ActionError("SYSINFO_ERROR", f"Falha ao coletar informações do sistema: {exc}")


if __name__ == "__main__":
    print("--- TESTE SYSINFO ---")
    print(handle_sysinfo({}))

    print("\n--- TESTE EXEC ---")
    print(handle_exec({"cmd": "whoami"}))