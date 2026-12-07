# Seção do relatório — Segurança e análise ética/legal (Pessoa 4)

*Texto-base para o relatório técnico. Ajustar numeração e referências ao montar o documento final.*

## Modelo de ameaça

A ferramenta dá a um operador remoto a capacidade de executar comandos, ler e gravar
arquivos e controlar mouse e teclado de outro computador. Em mãos erradas, isso é
exatamente o que um malware de acesso remoto (RAT) faz. Por isso a segurança foi
pensada a partir de três perguntas: quem pode conectar, quem pode ler o que trafega e
como a pessoa diante do agente sabe e controla o que está acontecendo.

Consideramos um atacante na mesma rede do laboratório capaz de observar e alterar
pacotes, de se passar pelo agente e de tentar conectar ao agente sem conhecer o
segredo. Ficaram fora do escopo um atacante com acesso administrativo a um dos dois
computadores (que poderia ler o `config.json` diretamente) e ataques de negação de
serviço.

## Canal cifrado com TLS

O agente é servidor TLS e apresenta um certificado autoassinado gerado localmente
(`python -m security.tls gerar-certificado`), com chave de curva elíptica P-256. A
chave privada é criada com permissão restrita e não sai do PC do agente. O controlador
recebe somente o certificado público e o usa como **única âncora de confiança**: não
consulta a lista de autoridades certificadoras do sistema. Assim, só o agente
verdadeiro consegue completar o handshake.

O contexto do cliente usa `CERT_REQUIRED` e `check_hostname=True`, e o nome esperado
(`agente-so`) fica gravado no certificado. Isso permite conectar pelo IP do
laboratório e ainda verificar a identidade do agente. A versão mínima é TLS 1.2. Não há
nenhuma opção para desativar a validação: um certificado errado gera
`SSLCertVerificationError` e a sessão termina antes de qualquer credencial ser enviada.
A camada de transporte da Pessoa 1 reforça a regra: o cliente se recusa a enviar AUTH ou
ações funcionais em canal sem TLS, e o agente responde `TLS_REQUIRED` se receber AUTH
sem TLS.

Durante a integração, um teste ponta a ponta mostrou que a primeira resposta demorava
exatamente o timeout de 5 s. A causa eram os *session tickets* que o servidor TLS 1.3
envia logo após o handshake: o `select()` do cliente acusava bytes no socket, mas
nenhum dado de aplicação chegava, e a leitura esperava o prazo inteiro. Como o projeto
não usa retomada de sessão, o servidor foi configurado com `num_tickets = 0`. A latência
do AUTH caiu para cerca de 45 ms, e um teste de regressão garante que continue abaixo de
1 s.

## Autenticação por token compartilhado

Depois do TLS, o controlador envia `AUTH {"token": "..."}`. O token tem 256 bits
aleatórios (`secrets.token_urlsafe(32)`) e fica num `config.json` local, fora do Git e do
código-fonte. O agente:

- aceita somente o formato exato `{"token": <texto>}`;
- compara com `hmac.compare_digest`, em tempo constante, para não vazar por tempo de
  resposta quantos caracteres estão certos;
- permite **uma tentativa por conexão**: a falha gera `AUTH_FAILED`, a conexão é fechada
  e há uma espera de 1 s, o que torna força bruta impraticável (com 256 bits ela já seria
  inviável);
- cria um objeto de segurança novo para cada conexão, e a autorização é consultada de
  novo a cada ação. Fechar a sessão revoga a autorização.

Nenhuma ação funcional (EXEC, SYSINFO, LS, GET, PUT, mouse, teclado) é executada antes do
AUTH bem-sucedido. Isso foi verificado nos dois lados: o agente responde
`NOT_AUTHORIZED`, e o controlador nem envia a mensagem.

## Registros (logs)

O agente grava `logs/agent.log` (conexões aceitas e recusadas, IP do controlador, id,
ação, resultado, erros) e o controlador grava `logs/controller.log` (agente, início e fim
de sessão, ações, resultados e falhas), com horário UTC e rotação de arquivo. Um filtro
comum remove campos sensíveis (token, chaves, Base64), escapa quebras de linha (evita
linhas forjadas no log) e limita valores longos. Os testes procuram o token real nos
arquivos de log e exigem zero ocorrências.

## Transparência e consentimento

O agente nunca inicia sozinho: é executado manualmente pelo operador da máquina, mostra
um aviso permanente com o IP do controlador e pode ser encerrado localmente (Ctrl+C no
console; aviso em janela e kill switch completos no módulo da Pessoa 3). Só um
controlador é atendido por vez. Não foram implementados ocultação, início automático,
evasão de antivírus, autorreplicação ou captura de teclas fora da sessão visível. Essas
ausências são decisões de projeto: são justamente o que distingue uma ferramenta de
administração de um software malicioso.

## Análise ética e legal

**Ética.** A mesma técnica serve ao suporte técnico e à invasão. O que separa os dois
usos é o consentimento informado de quem está diante da máquina. Por isso o projeto torna
o controle impossível de ignorar (aviso permanente), reversível a qualquer momento (kill
switch local) e auditável (logs nos dois lados). As demonstrações foram feitas apenas em
computadores do grupo ou do laboratório, com autorização.

**Legislação brasileira.** A Lei 12.737/2012 incluiu no Código Penal o art. 154-A,
invasão de dispositivo informático. A Lei 14.155/2021 ampliou o tipo penal para
dispositivos "de uso alheio", deixou de exigir a violação de mecanismo de segurança e
elevou a pena para reclusão de 1 a 4 anos, e multa. Usar uma ferramenta como esta sem
autorização do titular do computador pode, portanto, configurar crime, mesmo que nenhum
dado seja alterado. A Lei Geral de Proteção de Dados (Lei 13.709/2018) também é relevante:
os logs guardam endereços IP e comandos, que podem ser dados pessoais. Por isso eles
ficam apenas localmente, fora do repositório, e registram o mínimo necessário.

## Limitações

- O token é igual nos dois PCs e fica em texto no `config.json`. Quem tiver acesso ao
  arquivo pode se autenticar. Uma evolução seria autenticação mútua com certificado de
  cliente.
- O certificado é autoassinado e distribuído manualmente. Não há revogação; se a chave
  vazar, é preciso gerar outro certificado e substituí-lo nos dois lados.
- A proteção contra força bruta é por conexão; não há bloqueio por IP após várias falhas.

## Referências

- Python Software Foundation. *ssl — TLS/SSL wrapper for socket objects*. Documentação do Python 3.
- Brasil. Lei nº 12.737, de 30 de novembro de 2012.
- Brasil. Lei nº 14.155, de 27 de maio de 2021.
- Brasil. Lei nº 13.709, de 14 de agosto de 2018 (LGPD).
