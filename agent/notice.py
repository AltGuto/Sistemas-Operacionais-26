import ctypes
import threading
import tkinter as tk
from queue import Empty
from ctypes import wintypes
from tkinter import ttk
from agent.main import ActionError, AgentServer
from agent.handlers.input import (
    clicar_mouse,
    executar_teclado,
    mover_mouse,
    rolar_mouse,
)

encerrar = threading.Event()
falha_no_atalho = threading.Event()


def aguardar_atalho():
    windows = ctypes.windll.user32
    ctrl_shift = 0x0002 | 0x0004
    tecla_f9 = 0x78

    if not windows.RegisterHotKey(None, 1, ctrl_shift, tecla_f9):
        falha_no_atalho.set()
        return

    try:
        mensagem = wintypes.MSG()
        while windows.GetMessageW(ctypes.byref(mensagem), None, 0, 0) > 0:
            if mensagem.message == 0x0312 and mensagem.wParam == 1:
                encerrar.set()
                break
    finally:
        windows.UnregisterHotKey(None, 1)

def encerrar_demonstracao():
    servidor.stop()
    janela.destroy()

def verificar_atalho():
    if encerrar.is_set():
        encerrar_demonstracao()
        return

    if falha_no_atalho.is_set():
        texto_atalho.config(text="Atalho indisponível. Use o botão para encerrar.")
        return

    janela.after(50, verificar_atalho)


janela = tk.Tk()
janela.title("Trabalho de Sistemas Operacionais")
janela.attributes("-topmost", True)

painel = ttk.Frame(janela, padding=20)
painel.pack()

mensagem_sessao = tk.StringVar(value="Aguardando conexão — Trabalho de SO")
endereco_controlador = tk.StringVar(value="Controlador: aguardando conexão")

ttk.Label(
    painel,
    textvariable=mensagem_sessao,
    font=("Segoe UI", 12, "bold"),
    wraplength=380,
).pack(anchor="w")

ttk.Label(
    painel,
    textvariable=endereco_controlador,
).pack(anchor="w", pady=(8, 16))

ttk.Button(
    painel,
    text="Encerrar demonstração",
        command=encerrar_demonstracao,
).pack(anchor="w")

texto_atalho = ttk.Label(painel, text="Atalho para encerrar: Ctrl + Shift + F9")
texto_atalho.pack(anchor="w", pady=(8, 0))

def adaptar_acao(funcao):
    def executar(args, sessao):
        if sessao.stopping.is_set():
            raise ActionError("SESSION_CLOSING", "A sessão está encerrando.")

        try:
            funcao(args)
        except ValueError as erro:
            raise ActionError("INVALID_ARGS", str(erro)) from erro

        return {"executado": True}

    return executar


def atualizar_aviso():
    # Limita o trabalho por rodada para manter o botão e o atalho responsivos.
    for _ in range(128):
        try:
            evento = servidor.notices.get_nowait()
        except Empty:
            break

        tipo = evento["kind"]
        if tipo in ("connected", "disconnected"):
            mensagem_sessao.set("Aguardando conexão — Trabalho de SO")
            endereco_controlador.set("Controlador: aguardando conexão")
        elif tipo == "response" and evento.get("action") == "AUTH":
            if evento.get("ok"):
                mensagem_sessao.set("Esta máquina está sob controle remoto — Trabalho de SO")
                endereco_controlador.set(f"Controlador: {evento['peer'][0]}")
            else:
                mensagem_sessao.set("Aguardando conexão — Trabalho de SO")
                endereco_controlador.set("Controlador: aguardando conexão")

    janela.after(50, atualizar_aviso)


acoes_de_entrada = {
    "MOUSE_MOVE": adaptar_acao(mover_mouse),
    "MOUSE_CLICK": adaptar_acao(clicar_mouse),
    "MOUSE_SCROLL": adaptar_acao(rolar_mouse),
    "KEY": adaptar_acao(executar_teclado),
}

servidor = AgentServer(host="127.0.0.1", port=0, handlers=acoes_de_entrada)
endereco, porta = servidor.start()
print(f"Servidor de teste iniciado em {endereco}:{porta}")

janela.protocol("WM_DELETE_WINDOW", encerrar_demonstracao)
threading.Thread(target=aguardar_atalho, daemon=True).start()
verificar_atalho()
atualizar_aviso()

try:
    janela.mainloop()
finally:
    servidor.stop()
    if servidor.wait_closed(timeout=3):
        print("Servidor encerrado.")
    else:
        print("O servidor ainda está encerrando.")