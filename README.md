# Sentinel SOC

[![backend](https://github.com/beladevduarte/sentinel-soc/actions/workflows/backend.yml/badge.svg?branch=main)](https://github.com/beladevduarte/sentinel-soc/actions/workflows/backend.yml)
[![frontend](https://github.com/beladevduarte/sentinel-soc/actions/workflows/frontend.yml/badge.svg?branch=main)](https://github.com/beladevduarte/sentinel-soc/actions/workflows/frontend.yml)

Centro de operações de segurança em miniatura: coleta logs de servidores Linux,
Windows, nginx e Wazuh, detecta tentativas de invasão e comportamento anormal,
agrupa os alertas em incidentes e dá ao analista um painel em tempo real para
investigar e registrar a resposta.

> *A small security operations center: log collection, Sigma-style rules, attack correlation, anomaly detection and incident response in real time. Python, PostgreSQL, Angular and Wazuh.*

**Demonstração online:** [beladevduarte.github.io/sentinel-soc](https://beladevduarte.github.io/sentinel-soc/). Abre no navegador, sem instalar nada: os alertas de um ataque do simulador vão chegando e dá para conduzir os incidentes.

![Visão geral: eventos, alertas por hora, entidades de maior risco e alertas ao vivo](docs/telas/visao-geral.png)

**Stack:** Python (FastAPI, SQLAlchemy) · PostgreSQL · Angular 22 · Wazuh · Docker

## O problema

Um ataque raramente aparece num alerta só. Uma varredura, dez senhas erradas, um login que deu certo e uma conta nova são quatro linhas soltas em logs diferentes. O Sentinel SOC junta essas linhas num incidente, mostra a ordem em que aconteceram e guarda o que foi feito a respeito.

No ataque do simulador, os eventos viram 28 alertas e os alertas viram 5 incidentes. O principal começa na varredura do site e termina em execução como root:

![Incidente com a linha do tempo do ataque, entidades envolvidas e a cadeia do ATT&CK](docs/telas/incidente.png)

## O que o sistema faz

| Etapa | Como |
|---|---|
| **Coleta** | Agente próprio em Python (só biblioteca padrão) acompanha `auth.log` e logs do nginx com retomada após reinício e detecção de rotação. Integração `custom-sentinel` recebe os alertas do Wazuh. Eventos do Windows chegam em JSON (Winlogbeat, NXLog). |
| **Normalização** | Cada fonte vira o mesmo formato de evento (`action`, `user`, `src_ip`, `host`...). Regra nova não precisa saber de onde o log veio. |
| **Assinaturas** | Regras em YAML num subconjunto do formato **Sigma**: modificadores `contains`, `re`, `cidr`, `gte`, condição com `and`/`or`/`not`/parênteses. 18 regras prontas para Linux, Windows, web e Wazuh. |
| **Correlação** | Força bruta por IP, *password spraying*, login bem-sucedido logo após força bruta, viagem impossível (distância geográfica / tempo entre logins) e acesso fora do expediente. |
| **Anomalia** | Primeiro acesso de um usuário a partir de um IP depois de um período de aprendizado, e volume de eventos de um host muito acima da média das últimas 24 h (*z-score*). |
| **Incidentes** | Alertas que compartilham IP, usuário ou host viram um incidente. Quando o mesmo incidente passa por três táticas do MITRE ATT&CK (ex.: reconhecimento → acesso inicial → execução), a severidade sobe sozinha. |
| **Resposta** | Fluxo de status com transições validadas (novo → triagem → investigação → contido → resolvido), responsável, anotações e resolução obrigatória para fechar. Relatório em Markdown com linha do tempo. |
| **Painel** | Feed de alertas ao vivo por Server-Sent Events, alertas por hora, entidades de maior risco, técnicas ATT&CK observadas e MTTR. |

## Arquitetura

```mermaid
flowchart LR
  subgraph Fontes
    L[Servidores Linux<br/>auth.log, sudo, useradd]
    N[nginx<br/>access.log]
    W[Windows<br/>Security / Sysmon]
    Z[Wazuh manager]
  end
  L & N -->|agente| I
  W -->|Winlogbeat JSON| I
  Z -->|custom-sentinel| I
  I[/API de ingestão/] --> P[Normalização]
  P --> R[Regras Sigma]
  P --> C[Correlação e anomalia]
  R & C --> A[(PostgreSQL)]
  A --> G[Agrupamento em incidentes]
  G -->|SSE| D[Painel Angular]
```

As janelas de correlação são consultadas no banco, não guardadas em memória:
o resultado é o mesmo se a API reiniciar no meio de um ataque ou se houver mais
de uma réplica recebendo eventos.

## Catálogo de detecções

IDs e táticas conferidos com o ATT&CK v20.2 (dezembro de 2026).

| ID | Detecção | ATT&CK |
|---|---|---|
| COR-001 | Força bruta: 10 falhas do mesmo IP em 5 min | T1110.001 |
| COR-002 | Password spraying: 5 contas diferentes do mesmo IP em 10 min | T1110.003 |
| COR-003 | Login válido de um IP com 5+ falhas nos 15 min anteriores | T1110, T1078 |
| COR-004 | Viagem impossível: velocidade entre dois logins acima de 900 km/h | T1078 |
| COR-005 | Login fora do expediente (com lista de contas de serviço liberadas) | T1078 |
| ANM-001 | Primeiro acesso do usuário a partir de um IP (após 10 logins de histórico) | T1078 |
| ANM-002 | Volume do host com z-score ≥ 4 sobre as últimas 24 h | — |
| LNX-001..006 | Root via SSH, conta criada, grupo privilegiado, shell via sudo, sudo negado, `curl \| sh` | T1078.003, T1136.001, T1098, T1548.003, T1059.004 |
| WIN-001..006 | Log de auditoria apagado, conta criada, admin adicionado, PowerShell codificado, serviço instalado, RDP externo | T1685.005, T1136.001, T1098, T1059.001, T1543.003, T1021.001 |
| WEB-001..004 | Scanner (sqlmap, nuclei...), SQL injection, path traversal, painel administrativo exposto | T1595, T1190 |
| WZH-001..002 | Alerta do Wazuh nível 12+, integridade de arquivo em diretórios do sistema | — |

Os limites são configuráveis por variável de ambiente (`SENTINEL_BF_THRESHOLD`,
`SENTINEL_TRAVEL_KMH`, `SENTINEL_HOURS_START`...). Veja `backend/sentinel/config.py`.

### Escrevendo uma regra

```yaml
id: LNX-006
title: Comando de download e execução via sudo
severity: high
tactic: execution
mitre: [T1059.004, T1105]
detection:
  download:
    extra.command|contains: [curl, wget]
  pipe:
    extra.command|re: '\|\s*(ba)?sh'
  condition: download and pipe
```

Basta salvar em `backend/sentinel/rules/`. A API recusa subir com regra
inválida (condição mal formada, seleção inexistente, id repetido), e o teste
`test_all_bundled_rules_load` pega o erro antes do merge.

## Rodando

```bash
cp .env.example .env          # troque os tokens
docker compose up --build     # API em :8000, painel em :4200
python simulator/simulate.py --token <SENTINEL_INGEST_TOKEN>
```

Entre no painel com qualquer nome e o `SENTINEL_ANALYST_TOKEN`. O simulador
envia 14 dias de acessos normais (para o aprendizado de comportamento) e depois
um ataque completo: varredura web, spraying e força bruta no SSH, login com a
senha descoberta, `curl | bash`, conta nova no grupo sudo, viagem impossível e,
no Windows, PowerShell codificado e log de segurança apagado. Todos os IPs são
de faixas de documentação (RFC 5737).

Sem Docker:

```bash
cd backend && pip install -r requirements-dev.txt
uvicorn sentinel.main:app --reload            # SQLite local, sem tokens
cd ../frontend && npm ci && npm start
```

### Coletando de servidores reais

```bash
python agent/sentinel_agent.py --url https://soc.exemplo --token $TOKEN \
  --watch /var/log/auth.log:syslog --watch /var/log/nginx/access.log:nginx
```

### Integrando o Wazuh

`docker compose --profile wazuh up` sobe um Wazuh manager com o script
`wazuh/custom-sentinel` montado em `/var/ossec/integrations`. Acrescente o
bloco de `wazuh/ossec.conf.example` ao `ossec.conf` do manager (com o token de
coleta) e reinicie. Alertas de nível 7 ou mais passam a chegar ao Sentinel,
com o mapeamento ATT&CK que o próprio Wazuh já faz.

## Segurança da própria ferramenta

- Tokens separados para coletores e analistas, comparados em tempo constante.
- Token por pessoa (`SENTINEL_ANALYST_TOKENS=ana:...,bruno:...`): o histórico do
  incidente registra o dono do token. Com o token único, o nome é o que cada
  pessoa informa ao entrar.
- O conteúdo do log é tratado como entrada hostil. Um campo maior que a coluna é
  cortado e marcado, e uma linha malformada é descartada sozinha. Sem isso, um
  visitante do site poderia parar a coleta com um único registro no log do nginx.
- Texto de log não vira link nem HTML no relatório em Markdown.
- O stream do painel não leva o token na URL: o painel troca o token por um
  ticket de uso único que expira em 30 s (o `EventSource` do navegador não
  envia cabeçalhos, e URL com segredo acaba em log de proxy).
- Token do analista guardado em `sessionStorage`, não em `localStorage`.
- Container da API roda com usuário sem privilégio; nginx com CSP e
  `X-Frame-Options`.
- Lotes de ingestão limitados a 5.000 itens. Cada lote do agente tem um identificador,
  e o reenvio depois de uma queda de rede não conta os eventos duas vezes.

## Testes

```bash
cd backend && python -m pytest -q
cd frontend && npx ng test --watch=false
```

O CI roda os testes em SQLite e em PostgreSQL, o lint (ruff com regras de segurança do Bandit) e um teste
de fumaça que sobe a API contra um PostgreSQL de verdade, executa o simulador e
confere se o ataque virou incidente crítico.

### Demonstração online

O painel publicado no GitHub Pages não tem servidor. As respostas foram gravadas da API por `backend/tools/gravar_demo.py`, que roda o simulador contra a aplicação real, e os horários são trazidos para agora. Para rodar localmente: `cd frontend && npx ng serve --configuration demo`.

## Limitações conhecidas

- O syslog antigo (`Dec 17 10:01:02`) não informa o fuso. O agente envia o do
  servidor; quem chama a API direto precisa mandar `utc_offset_min`, senão a hora é
  lida como UTC.
- Se o agente reiniciar com um lote sem confirmação, as linhas são lidas de novo e
  podem se repetir.
- Os tickets e os alertas ao vivo ficam na memória da API: com mais de uma réplica,
  o painel precisa de afinidade de sessão ou de um barramento compartilhado.

- A geolocalização usa um CSV com faixas de demonstração. Em produção, troque
  por uma exportação do GeoLite2 no mesmo formato (`SENTINEL_GEOIP_FILE`).
- A correlação roda na mesma transação da ingestão. Para volumes altos, o
  próximo passo é uma fila (Redis Streams ou Kafka) entre ingestão e detecção.
- Sem retenção automática de eventos: configure particionamento por data no
  PostgreSQL se for guardar meses de log.

## Licença

Todos os direitos reservados. O código está público para leitura e avaliação; para reutilizar, peça autorização. Veja o arquivo [LICENSE](LICENSE).
