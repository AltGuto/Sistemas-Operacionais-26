# Roteiro de testes e demonstração

Consolidação: Pessoa 4. Cada integrante entrega os testes e critérios de aceite do
próprio módulo; este roteiro reúne tudo. Registrar, em cada execução, data, versão do
Python, PCs usados e resultado.

> Testes funcionais e de entrada só em máquinas próprias/autorizadas e em rede controlada.

## 1. Pré-condições (antes de qualquer teste)

| # | Verificação | Responsável | Resultado |
| --- | --- | --- | --- |
| 1.1 | Todos usam Python 3.15.2 (`py -3.15 --version`). | Grupo | |
| 1.2 | `pip install -r requirements.txt` funciona no 3.15.2 (incluindo PyAutoGUI e cryptography). | Grupo | |
| 1.3 | `config.json` gerado; `python -m security.auth verificar` responde "Configuração válida". | P4 | |
| 1.4 | Certificado gerado no agente; impressão digital igual nos dois PCs (`python -m security.tls impressao-digital certs\agent.crt`). | P4 | |
| 1.5 | Firewall do agente libera a porta 5000 apenas para a rede privada. | P4 | |

## 2. Testes automáticos

```powershell
python -X utf8 -W error::ResourceWarning -m unittest discover -s tests -v
```

| Arquivo | Módulo | Qtde. | Responsável | Último resultado |
| --- | --- | --- | --- | --- |
| `tests/test_protocol.py` | Framing e envelope JSON | 24 | P1 | 24/24 ok (Python 3.13.18, 06/12/2026) |
| `tests/test_transport.py` | Transporte e sessões | 37 | P1 | 37/37 ok (Python 3.13.18, 06/12/2026) |
| `tests/test_security.py` | TLS, AUTH, logs, configuração, interface, GET/PUT ponta a ponta | 30 | P4 | 30/30 ok (Python 3.13.18, 06/12/2026) |
| `tests/test_system.py`, `test_file.py` | EXEC, SYSINFO, LS, GET, PUT | 6 | P2 | 6/6 ok (Python 3.13.18, 06/12/2026) |
| `docs/testes_pessoa3.txt` | Mouse, teclado, aviso, kill switch (testes manuais no Windows) | — | P3 | registrado pela Pessoa 3 |

A matriz de 20 requisitos do protocolo está em [entrega_pessoa1.md](entrega_pessoa1.md).
Os testes da Pessoa 4 usam **TLS real** (certificados temporários gerados na hora) em
`127.0.0.1`:

| Requisito de segurança | Teste |
| --- | --- |
| Token correto libera ações funcionais | `test_correct_token_unlocks_functional_actions` |
| Token incorreto é recusado e a conexão fecha | `test_wrong_token_rejected_and_connection_closed` |
| AUTH sem token / com campos extras / tipo errado | `test_missing_or_extra_auth_fields_rejected` |
| Ação funcional sem AUTH recusada pelo agente | `test_functional_action_without_auth_refused_by_agent` |
| Controlador não envia ação antes do AUTH | `test_client_refuses_functional_action_before_auth` |
| Uma tentativa por conexão; fechar revoga | `test_second_auth_attempt_is_refused`, `test_close_revokes_authorization` |
| Certificado diferente do esperado é recusado | `test_unexpected_certificate_rejected` |
| Nome do certificado diferente é recusado | `test_wrong_server_name_rejected` |
| Cliente sem TLS não consegue conversar | `test_plaintext_client_cannot_talk_to_agent` |
| Validação de certificado sempre ligada, TLS ≥ 1.2 | `test_client_context_requires_validation` |
| Resposta ao AUTH rápida sobre TLS real | `test_auth_answered_quickly_over_real_tls` |
| `agent.log` registra conexão, AUTH e ações, sem token/chave | `test_logs_record_session_without_secrets`, `test_failed_auth_logged_without_token` |
| `controller.log` registra agente, ações e erros, sem token/Base64 | `test_controller_log_has_actions_but_no_token` |
| Filtro de logs remove segredos e limita textos | `test_sanitize_removes_sensitive_fields_and_truncates`, `test_log_event_never_writes_token` |
| Configuração: geração, exemplo recusado, erros sem token | `test_generate_and_load_config`, `test_example_config_is_rejected_as_real_config`, `test_invalid_configs`, `test_config_error_message_never_contains_token` |
| Interface: AUTH automático, bloqueio antes do AUTH, entradas inválidas | `test_auth_sent_automatically_then_commands_unlocked`, `test_auth_failure_and_disconnect`, `test_invalid_input_rejected` |
| PUT e GET reais pela interface, 3 blocos, SHA-256 conferido | `test_put_then_get_round_trip_with_integrity` |
| Download corrompido descartado (sem arquivo final nem `.part`) | `test_corrupted_download_is_discarded` |
| Agente liga todas as ações aos handlers das Pessoas 2 e 3 | `test_build_handlers_maps_all_actions` |

## 3. Testes manuais de segurança (dois PCs) — P4

| # | Passo | Resultado esperado | Ok? |
| --- | --- | --- | --- |
| 3.1 | Iniciar agente e controlador com o mesmo `config.json`; Conectar. | Indicador verde "Autenticado"; `agent.log` mostra "Conexão aceita" e "AUTH aceito". | |
| 3.2 | No controlador, trocar 1 caractere do token e conectar. | "Autenticação recusada"; conexão encerrada; `agent.log` com "AUTH recusado", sem o token. | |
| 3.3 | No controlador, usar o `agent.crt` de outro certificado (gerar um em pasta temporária). | Erro `SSLCertVerificationError`; nenhum AUTH chega ao agente. | |
| 3.4 | Alterar `controller.server_name` para outro nome. | Erro de verificação de certificado. | |
| 3.5 | Abrir `logs/agent.log` e `logs/controller.log` e buscar (Ctrl+F) o token. | Nenhuma ocorrência; não há chaves nem Base64. | |
| 3.6 | Com uma sessão ativa, tentar conectar um segundo controlador. | Segunda conexão recusada; `agent.log` registra "Conexão recusada". | |
| 3.7 | Enviar comandos e manter a janela em uso durante a espera. | Interface não congela; botão Enviar desabilitado até a resposta. | |
| 3.8 | No agente, botão "Encerrar demonstração" e, em outra rodada, Ctrl+Shift+F9 com o foco em outro programa. | Sessão e programa encerrados sem depender do controlador; controlador mostra "Desconectado". | |
| 3.9 | `git status` / `git ls-files` antes da entrega. | Nenhum `config.json`, `certs/`, `*.key`, `logs/`. | |

## 4. Testes funcionais — P2 (a preencher pela Pessoa 2)

| # | Ação | Caso | Resultado esperado | Ok? |
| --- | --- | --- | --- | --- |
| 4.1 | EXEC `{"cmd": "whoami"}` | Sucesso | stdout com o usuário, `codigo_saida` 0. | |
| 4.2 | EXEC comando inexistente | Erro | stderr preenchido, código ≠ 0, sem travar. | |
| 4.3 | SYSINFO | Sucesso | SO, usuário, hostname, CPU, memória, discos. | |
| 4.4 | LS `{"path": "."}` | Sucesso | Itens da pasta de transferência. | |
| 4.5 | LS `{"path": "..\\.."}` ou caminho absoluto | Recusa | Erro controlado, nada fora da pasta. | |
| 4.6 | GET / PUT de arquivo de teste | Sucesso | SHA-256 e tamanho conferidos; `.part` renomeado só após validar. | |
| 4.7 | PUT com hash incorreto | Falha | Erro de integridade; arquivo final não criado. | |

## 5. Testes de entrada e transparência — P3 (a preencher pela Pessoa 3)

| # | Ação | Resultado esperado | Ok? |
| --- | --- | --- | --- |
| 5.1 | MOUSE_MOVE absoluto e relativo | Cursor na posição pedida. | |
| 5.2 | MOUSE_CLICK left/right/middle, simples e duplo | Clique correspondente. | |
| 5.3 | MOUSE_SCROLL dx/dy | Rolagem correspondente. | |
| 5.4 | KEY texto e combo `["ctrl","c"]` | Texto digitado / atalho executado. | |
| 5.5 | Aviso visível | Texto obrigatório e IP do controlador sempre visíveis durante a sessão. | |
| 5.6 | Kill switch com controlador desconectado à força | Agente encerra mesmo assim. | |

## 6. Validação final (antes de entregar)

1. Clonar o repositório limpo em outra pasta.
2. Seguir o README do zero (instalação, certificado, config, execução).
3. Rodar todos os testes automáticos e registrar o resultado na seção 2.
4. Executar as seções 3, 4 e 5 em dois PCs autorizados.
5. Ensaiar a demonstração abaixo cronometrando.
6. Conferir que nenhum segredo está versionado (item 3.9).

## 7. Sequência da demonstração (até 5 minutos)

| Tempo | Quem | O que mostrar |
| --- | --- | --- |
| 0:00–0:30 | P4 | Objetivo, princípio de uso autorizado, arquitetura (controlador ⇄ TLS ⇄ agente). |
| 0:30–1:15 | P1 | Agente iniciado manualmente; conexão; PING; framing e envelope JSON no log. |
| 1:15–2:00 | P4 | Certificado validado; AUTH automático (verde); tentativa com token errado recusada; logs sem segredo. |
| 2:00–3:15 | P2 | SYSINFO, EXEC `whoami`, LS e uma transferência GET/PUT com SHA-256. |
| 3:15–4:15 | P3 | Aviso visível com IP do controlador; MOUSE_MOVE/CLICK e KEY numa janela de bloco de notas. |
| 4:15–5:00 | P4 | Kill switch local encerrando a sessão; conclusão e limitações. |
