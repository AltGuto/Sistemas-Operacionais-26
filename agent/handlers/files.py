"""Handlers de arquivos da Pessoa 2: LS, GET e PUT com blocos e SHA-256."""

import base64
import hashlib
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from agent.main import ActionError

# Pasta permitida na raiz do projeto
BASE_DIR = Path(__file__).resolve().parents[2] / "transfer"
BASE_DIR.mkdir(parents=True, exist_ok=True)

CHUNK_SIZE = 128 * 1024  # 128 KiB antes do Base64


def _resolver_caminho_seguro(caminho_relativo: str) -> Path:
    """Garante que o caminho fique estritamente dentro de transfer/."""
    if not isinstance(caminho_relativo, str) or not caminho_relativo.strip():
        raise ActionError("INVALID_ARGS", "Caminho vazio ou inválido.")

    if Path(caminho_relativo).is_absolute():
        raise ActionError("ACCESS_DENIED", "Caminhos absolutos não são permitidos.")

    if ".." in Path(caminho_relativo).parts:
        raise ActionError("ACCESS_DENIED", "Navegação com '..' não é permitida.")

    destino = (BASE_DIR / caminho_relativo).resolve()
    if destino != BASE_DIR and BASE_DIR not in destino.parents:
        raise ActionError("ACCESS_DENIED", "Acesso fora da pasta permitida.")

    return destino


def handle_ls(args: dict, session=None) -> dict:
    rel_path = args.get("path", ".")
    alvo = _resolver_caminho_seguro(rel_path)

    if not alvo.exists() or not alvo.is_dir():
        raise ActionError("NOT_FOUND", "Diretório não encontrado.")

    itens = []
    for entry in alvo.iterdir():
        stat = entry.stat()
        itens.append({
            "nome": entry.name,
            "tipo": "diretorio" if entry.is_dir() else "arquivo",
            "tamanho": stat.st_size,
            "modificado_em": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        })

    return {"path": rel_path, "itens": itens}


def handle_get(args: dict, session) -> dict:
    """Envia FILE_META, FILE_CHUNK(s) e FILE_END pela session da Pessoa 1."""
    rel_path = args.get("path", "")
    arquivo = _resolver_caminho_seguro(rel_path)

    if not arquivo.exists() or not arquivo.is_file():
        raise ActionError("NOT_FOUND", "Arquivo não encontrado.")

    tamanho_total = arquivo.stat().st_size
    total_blocos = (tamanho_total + CHUNK_SIZE - 1) // CHUNK_SIZE if tamanho_total > 0 else 0
    transfer_id = str(uuid.uuid4())

    # Calcula SHA-256 antes para informar no FILE_META
    hasher = hashlib.sha256()
    with open(arquivo, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            hasher.update(chunk)
    digest = hasher.hexdigest()

    session.send_event("FILE_META", {
        "transfer_id": transfer_id,
        "nome": arquivo.name,
        "tamanho": tamanho_total,
        "total_blocos": total_blocos,
        "sha256": digest,
    })

    with open(arquivo, "rb") as f:
        indice = 0
        while chunk := f.read(CHUNK_SIZE):
            if session.stopping.is_set():
                raise ActionError("ABORTED", "Transferência interrompida pelo agente.")
            session.send_event("FILE_CHUNK", {
                "transfer_id": transfer_id,
                "indice": indice,
                "data_b64": base64.b64encode(chunk).decode("ascii"),
            })
            indice += 1

    session.send_event("FILE_END", {
        "transfer_id": transfer_id,
        "tamanho": tamanho_total,
        "sha256": digest,
    })

    return {
        "transfer_id": transfer_id,
        "arquivo": arquivo.name,
        "tamanho": tamanho_total,
        "sha256": digest,
    }


def handle_put(args: dict, session) -> dict:
    """Recebe FILE_META, FILE_CHUNK(s) e FILE_END em .part temporário e valida integridade."""
    rel_path = args.get("path", "")
    tamanho_esperado = args.get("size")
    sha256_esperado = args.get("sha256")

    if not isinstance(tamanho_esperado, int) or tamanho_esperado < 0 or not isinstance(sha256_esperado, str):
        raise ActionError("INVALID_ARGS", "PUT exige 'path', 'size' (int) e 'sha256' (str).")

    destino_final = _resolver_caminho_seguro(rel_path)
    destino_final.parent.mkdir(parents=True, exist_ok=True)
    arquivo_part = destino_final.with_suffix(destino_final.suffix + f".{uuid.uuid4().hex[:8]}.part")

    # Recebe primeiro o FILE_META do controlador
    msg_meta = session.receive_event()
    if msg_meta["acao"] != "FILE_META":
        raise ActionError("PROTOCOL_SEQUENCE", "Esperado evento FILE_META após PUT.")

    meta_args = msg_meta["args"]
    transfer_id = meta_args.get("transfer_id")
    if not transfer_id:
        raise ActionError("INVALID_META", "transfer_id ausente no FILE_META.")

    hasher = hashlib.sha256()
    bytes_recebidos = 0
    indice_esperado = 0

    try:
        with open(arquivo_part, "wb") as f:
            while True:
                if session.stopping.is_set():
                    raise ActionError("ABORTED", "Transferência interrompida pelo agente.")

                evento = session.receive_event()
                acao = evento["acao"]
                ev_args = evento["args"]

                if ev_args.get("transfer_id") != transfer_id:
                    raise ActionError("INVALID_TRANSFER", "transfer_id divergente durante transferência.")

                if acao == "FILE_CHUNK":
                    if ev_args.get("indice") != indice_esperado:
                        raise ActionError("OUT_OF_ORDER", f"Esperado bloco {indice_esperado}, recebido {ev_args.get('indice')}.")
                    try:
                        dados = base64.b64decode(ev_args["data_b64"], validate=True)
                    except Exception:
                        raise ActionError("INVALID_CHUNK", "Bloco Base64 corrompido.")
                    f.write(dados)
                    hasher.update(dados)
                    bytes_recebidos += len(dados)
                    indice_esperado += 1

                elif acao == "FILE_END":
                    break
                else:
                    raise ActionError("PROTOCOL_SEQUENCE", f"Evento inesperado durante PUT: {acao}")

        hash_calculado = hasher.hexdigest()
        if bytes_recebidos != tamanho_esperado or hash_calculado != sha256_esperado:
            raise ActionError("INTEGRITY_ERROR", "Tamanho final ou SHA-256 não confere.")

        os.replace(arquivo_part, destino_final)
        return {
            "transfer_id": transfer_id,
            "arquivo": destino_final.name,
            "tamanho": bytes_recebidos,
            "sha256": hash_calculado,
        }
    except Exception:
        arquivo_part.unlink(missing_ok=True)
        raise
    