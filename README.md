# Sistemas-Operacionais-26 — Ferramenta de Administração Remota via Sockets

Trabalho final de Sistemas Operacionais. Um **controlador** (cliente TCP com
interface Tkinter) conecta-se a um **agente** (servidor TCP) por um canal **TLS**,
autentica com um **token compartilhado** e envia comandos (EXEC, SYSINFO, LS,
GET/PUT, mouse e teclado) usando JSON com cabeçalho de tamanho de 4 bytes.

> **Uso permitido:** somente em computadores próprios ou do laboratório, com
> autorização explícita. O agente é iniciado manualmente, mostra um aviso
> permanente, registra a atividade em log e pode ser encerrado localmente a
> qualquer momento. Não há ocultação, persistência, evasão, propagação ou coleta
> escondida.

## Pré-requisitos

- Windows 10 ou 11.
- Python **3.15.2** (versão acordada pelo grupo), com Tkinter (já vem no instalador oficial).
- Os dois computadores na mesma rede privada/de laboratório, porta TCP **5000** liberada
  no firewall do PC do agente (somente para a rede privada).

## Instalação

Na raiz do projeto, nos dois computadores:

```powershell
py -3.15 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

`cryptography` só é usado para gerar o certificado do agente e `pynput` para clique
do mouse e teclado. Protocolo, TLS, autenticação, logs e interfaces usam apenas a
biblioteca padrão.

## Configuração (uma vez)

Os passos 1 e 2 são feitos **no PC do agente**.

1. **Gerar o certificado do agente** (`certs/agent.crt` público e `certs/agent.key` privado):

   ```powershell
   python -m security.tls gerar-certificado --nome agente-so
   ```

   O comando mostra a impressão digital SHA-256 do certificado, para conferir nos dois PCs.

2. **Gerar o `config.json` com um token aleatório** (a partir de `config.example.json`):

   ```powershell
   python -m security.auth gerar-config
   ```

   No `config.json`, ajuste `agent.host` para o IP privado do PC do agente
   (por exemplo `192.168.0.20`). Use `127.0.0.1` para testar tudo no mesmo PC.

3. **Levar para o PC do controlador**, por pendrive ou pasta da rede local:
   - `config.json` (mesmo token nos dois lados); ajuste `controller.host` para o IP do agente;
   - `certs/agent.crt` (**somente o certificado público**).

   A chave `certs/agent.key` **nunca sai do PC do agente**.

4. Confira: `python -m security.auth verificar` (valida sem mostrar o token).

Campos do `config.json`:

| Campo | Significado |
| --- | --- |
| `token` | Segredo compartilhado (gerado; mínimo 32 caracteres). |
| `agent.host` / `agent.port` | Endereço em que o agente escuta (padrão `127.0.0.1:5000`). |
| `agent.cert_file` / `agent.key_file` | Certificado e chave privada do agente. |
| `controller.host` / `controller.port` | Agente que a interface sugere ao abrir. |
| `controller.agent_cert` | Certificado público esperado do agente. |
| `controller.download_dir` | Onde o controlador salva os arquivos do GET (padrão `downloads`). |
| `controller.server_name` | Nome gravado no certificado (padrão `agente-so`). |
| `*.log_file` / `*.timeout` | Arquivo de log e timeout de rede (segundos). |

Caminhos relativos são resolvidos a partir da pasta do `config.json`.

## Execução

**No PC do agente** (início manual):

```powershell
python -m agent.iniciar_agente
```

Abre a janela de aviso da Pessoa 3, sempre por cima das outras. Depois do AUTH ela
mostra *"Esta máquina está sob controle remoto — Trabalho de SO"* e o IP do
controlador. **Kill switch local:** botão "Encerrar demonstração", atalho
**Ctrl + Shift + F9** ou fechar a janela. Isso encerra a sessão e o agente.

Os arquivos de LS, GET e PUT ficam na pasta `transfer/` da raiz do projeto do agente
(Pessoa 2); nada fora dela é acessível.

**No PC do controlador:**

```powershell
python -m controller.main
```

1. Confira o IP e a porta do agente e clique em **Conectar**.
2. O controlador valida o certificado do agente e envia `AUTH` automaticamente.
   O indicador fica verde (**Autenticado**) quando o token é aceito.
3. Escolha a ação, ajuste os argumentos JSON (um modelo aparece ao trocar a ação) e
   clique em **Enviar**. As respostas aparecem na área inferior.
   - **GET** `{"path": "arquivo.txt"}` baixa de `transfer/` do agente para `downloads/`.
   - **PUT**: clique em **Arquivo…**, escolha o arquivo e envie. Ele vai para
     `transfer/` do agente.
   - Nos dois sentidos o tamanho e o SHA-256 são conferidos antes de o arquivo final
     aparecer; se não conferirem, a cópia parcial é apagada.
4. **Desconectar** encerra a sessão; `CLOSE` encerra pelo protocolo.

Os dois programas aceitam `--config caminho\config.json`.

## Testes

```powershell
python -X utf8 -W error::ResourceWarning -m unittest discover -s tests -v
```

Usam somente `127.0.0.1` e portas efêmeras. Roteiro completo (automático, manual e
demonstração): [docs/roteiro_testes.md](docs/roteiro_testes.md).

## Estrutura

```text
agent/        main.py (servidor, P1), iniciar_agente.py (ponto de entrada único, P4),
              notice.py (aviso e kill switch, P3), handlers/system.py e files.py (P2),
              handlers/input.py (P3)
common/       protocol.py — envelope JSON e framing (P1)
controller/   connection.py (transporte, P1), ui.py e main.py (interface, P4)
security/     tls.py, auth.py, logging_config.py (P4)
tests/        testes de protocolo, transporte e segurança
docs/         protocolo.md, roteiro_testes.md, seções do relatório
```

`agent/iniciar_agente.py` liga as ações aos handlers das Pessoas 2 e 3 em
`build_handlers()`. Para a demonstração local da Pessoa 3, sem TLS:
`python -m agent.notice`.

## Segurança e o que nunca vai para o Git

- TLS 1.2+ com o certificado do agente como única âncora de confiança; o controlador
  sempre valida certificado e nome. Não existe opção para desativar a validação.
- Token só trafega dentro do TLS, é comparado com `hmac.compare_digest`, vale para uma
  tentativa por conexão e a falha encerra a conexão.
- Logs em `logs/agent.log` e `logs/controller.log`, sem tokens, chaves ou Base64.
- **Fora do Git** (já no `.gitignore`): `config.json`, `certs/`, `*.key`, `*.pem`,
  `*.crt`, `logs/`, `transfer/`, `downloads/`. Versione só o `config.example.json`.

## Problemas comuns

| Sintoma | Causa provável |
| --- | --- |
| `SSLCertVerificationError` | `agent.crt` do controlador não é o do agente, ou `server_name` diferente do usado ao gerar o certificado. |
| "Autenticação recusada" | Tokens diferentes nos dois `config.json`. |
| Conexão recusada / timeout | Agente não iniciado, IP errado em `agent.host` ou firewall bloqueando a porta 5000. |
| "Atalho indisponível" no aviso | Outro programa já usa Ctrl+Shift+F9; use o botão. |
| Erro em MOUSE_CLICK ou KEY | `pynput` não instalado (`pip install -r requirements.txt`). |
| "token ainda é o valor de exemplo" | Rode `python -m security.auth gerar-config`. |

## Integrantes e responsabilidades

| Integrante | Módulo |
| --- | --- |
| Pessoa 1 | Sockets TCP, framing JSON, transporte e `docs/protocolo.md`. |
| Pessoa 2 | EXEC, SYSINFO, LS, GET, PUT e integridade dos arquivos. |
| Pessoa 3 | Mouse, teclado, aviso visível, início manual e kill switch. |
| Pessoa 4 | TLS, autenticação, logs, interface do controlador, README, roteiro e demonstração. |
