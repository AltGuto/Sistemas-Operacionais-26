def calcular_destino(x_atual, y_atual, x, y, absoluto):
    if absoluto:
        return x, y

    return x_atual + x, y_atual + y

def validar_clique(args):
    if not isinstance(args, dict):
        raise ValueError("Os argumentos do clique devem ser um dicionário.")

    botao = args.get("button")
    if botao not in ("left", "right", "middle"):
        raise ValueError("O botão deve ser left, right ou middle.")

    duplo = args.get("double")
    if not isinstance(duplo, bool):
        raise ValueError("O campo double deve ser True ou False.")

    return botao, duplo

def validar_rolagem(args):
    if not isinstance(args, dict):
        raise ValueError("Os argumentos da rolagem devem ser um dicionário.")

    dx = args.get("dx")
    dy = args.get("dy")

    if type(dx) is not int or type(dy) is not int:
        raise ValueError("Os campos dx e dy devem ser números inteiros.")

    return dx, dy

def rolar_mouse(args):
    import ctypes

    dx, dy = validar_rolagem(args)
    mouse_event = ctypes.windll.user32.mouse_event

    if dx:
        mouse_event(0x01000, 0, 0, dx, 0)  # Rolagem horizontal
    if dy:
        mouse_event(0x00800, 0, 0, dy, 0)  # Rolagem vertical

def validar_movimento(args):
    if not isinstance(args, dict):
        raise ValueError("Os argumentos do movimento devem ser um dicionário.")

    x = args.get("x")
    y = args.get("y")
    absoluto = args.get("abs")

    if type(x) is not int or type(y) is not int:
        raise ValueError("Os campos x e y devem ser números inteiros.")

    if not isinstance(absoluto, bool):
        raise ValueError("O campo abs deve ser True ou False.")

    return x, y, absoluto

def validar_teclado(args):
    if not isinstance(args, dict):
        raise ValueError("Os argumentos do teclado devem ser um dicionário.")

    if ("text" in args) == ("combo" in args):
        raise ValueError("Informe apenas um dos campos: text ou combo.")

    if "text" in args:
        texto = args["text"]
        if not isinstance(texto, str) or texto == "":
            raise ValueError("O campo text deve conter um texto não vazio.")
        return "text", texto

    teclas = args["combo"]
    if not isinstance(teclas, list) or not teclas:
        raise ValueError("O campo combo deve conter uma lista de teclas.")

    for tecla in teclas:
        if not isinstance(tecla, str) or not tecla.strip():
            raise ValueError("Cada tecla deve ter um nome não vazio.")

    return "combo", teclas

def executar_teclado(args):
    from contextlib import ExitStack
    from time import sleep
    from pynput.keyboard import Controller, Key, KeyCode

    tipo, conteudo = validar_teclado(args)
    teclado = Controller()

    if tipo == "text":
        for caractere in conteudo:
            teclado.type(caractere)
            sleep(0.15)
        return

    teclas = []
    for nome in conteudo:
        nome = nome.strip().lower()
        if nome == "ctrl":
            tecla = Key.ctrl_l
        elif len(nome) == 1 and nome.isascii() and nome.isalnum():
            tecla = KeyCode.from_vk(ord(nome.upper()))
        else:
            tecla = Key.__members__.get(nome)
            if tecla is None:
                raise ValueError(f"Tecla desconhecida na combinação: {nome}")
        teclas.append(tecla)

    with ExitStack() as pressionadas:
        for tecla in teclas[:-1]:
            pressionadas.enter_context(teclado.pressed(tecla))
        teclado.tap(teclas[-1])

def mover_mouse(args):
    import ctypes
    from ctypes import wintypes

    x, y, absoluto = validar_movimento(args)

    if absoluto:
        destino_x, destino_y = x, y
    else:
        posicao = wintypes.POINT()
        if not ctypes.windll.user32.GetCursorPos(ctypes.byref(posicao)):
            raise ctypes.WinError()

        destino_x, destino_y = calcular_destino(
            posicao.x, posicao.y, x, y, absoluto=False
        )

    if not ctypes.windll.user32.SetCursorPos(destino_x, destino_y):
        raise ctypes.WinError()

def clicar_mouse(args):
    from pynput.mouse import Button, Controller

    botao, duplo = validar_clique(args)
    botoes = {
        "left": Button.left,
        "right": Button.right,
        "middle": Button.middle,
    }

    quantidade = 2 if duplo else 1
    Controller().click(botoes[botao], quantidade)        