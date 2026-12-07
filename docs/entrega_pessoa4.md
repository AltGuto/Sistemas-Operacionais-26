# Entrega da Pessoa 4

Data de referência: 06/12/2026.

## Arquivos entregues

| Arquivo | Conteúdo |
| --- | --- |
| `security/tls.py` | Contextos TLS do agente e do controlador, `make_server_wrapper` / `make_client_wrapper`, geração do certificado e impressão digital. |
| `security/auth.py` | Leitura e validação do `config.json`, `TokenSecurity` (contrato `SecuritySession`), `make_security_factory`, `auth_args`, geração do config com token. |
| `security/logging_config.py` | `setup_logging`, `get_logger`, `log_event`, `sanitize` (remove segredos). |
| `agent/iniciar_agente.py` | Ponto de entrada único do agente: TLS, AUTH, logs, handlers das Pessoas 2 e 3 e aviso da Pessoa 3. |
| `controller/ui.py` | `SessaoControlador` (lógica, testável, inclui GET/PUT com SHA-256) e `ControladorApp` (Tkinter). |
| `controller/main.py` | Inicialização do controlador. |
| `tests/test_security.py` | 30 testes (TLS real, AUTH, logs, configuração, interface, GET/PUT ponta a ponta). |
| `config.example.json`, `requirements.txt` | Configuração de exemplo sem segredo e dependências (`cryptography`, `pynput`). |
| `README.md`, `docs/roteiro_testes.md`, `docs/relatorio_pessoa4.md` | Documentação, roteiro consolidado e seção do relatório. |
| `.gitignore` | Acrescentados `certs/`, `*.crt` e `downloads/`. |

## Integração com as outras partes

- **Pessoa 1:** `agent/main.py`, `common/protocol.py` e `controller/connection.py` não
  foram alterados. A integração usa só os pontos previstos (`tls_wrapper`,
  `security_factory`, `notices`, `inbox`, `send_event`).
- **Pessoa 2:** `agent/handlers/system.py` e `files.py` usados sem alteração. A
  interface do controlador implementa o outro lado do GET/PUT com o mesmo formato de
  eventos.
- **Pessoa 3:** `agent/notice.py` foi reorganizado em funções (`criar_aviso`,
  `executar`, `ACOES_DE_ENTRADA`) para poder ser chamado pelo agente com TLS. A janela,
  os textos, o botão, o atalho Ctrl+Shift+F9 e o tratamento dos avisos continuam os
  mesmos. Duas mudanças: `ao_receber` repassa cada aviso ao `agent.log`, porque a fila
  só pode ter um leitor; e fora do Windows o atalho aparece como indisponível, em vez de
  derrubar a thread. `python -m agent.notice` continua rodando a demonstração local
  original.

## Testes executados

`python -X utf8 -W error::ResourceWarning -m unittest discover -s tests -v`: **97/97
aprovados** em Python 3.13.18 (61 da Pessoa 1, 6 da Pessoa 2 e 30 da Pessoa 4).

Teste ponta a ponta com o agente unificado (janela de aviso da Pessoa 3) e a interface
do controlador, os dois reais, com TLS em 127.0.0.1:
- certificado validado e AUTH aceito; o aviso mudou para "sob controle remoto" com o IP;
- EXEC, SYSINFO, LS, PUT e GET funcionaram, com SHA-256 conferido nos dois sentidos;
- o botão "Encerrar demonstração" encerrou o agente;
- nenhuma ocorrência do token nem de Base64 nos dois logs.

O ambiente de teste era Linux. Por isso MOUSE_MOVE respondeu `HANDLER_ERROR` (usa API
do Windows) e o atalho apareceu como indisponível. Mouse, teclado e atalho precisam ser
conferidos no Windows (seção 5 do roteiro).

## Achado de robustez (para a Pessoa 1)

Quando só chegam registros de controle TLS (por exemplo, *session tickets* do TLS
1.3), `select()` acusa leitura, mas `recv_exact` espera o timeout inteiro, atrasando o
comando seguinte em 5 s. Contornado em `security/tls.py` com `num_tickets = 0`; vale
considerar no transporte.

## Pendências do grupo

- Validar tudo no Python 3.15.2, incluindo `cryptography` e `pynput`.
- Teste entre dois computadores (seções 3, 4 e 5 do roteiro).
- Atualizar a linha do AUTH em `docs/protocolo.md`: formato `{"token": "<segredo>"}`.
- O commit da Pessoa 2 na `main` inclui `.vscode/settings.json`, que é configuração
  pessoal do editor; o grupo pode decidir se mantém.
- Juntar as seções do relatório (Pessoa 4 revisa).
