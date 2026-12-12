<!-- translation: lang=pt source=plugins/purple-team/skills/detection-and-logging-coverage/SKILL.md source-sha256=c1f18898290f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Cobertura de detecção e de registro de logs

> Tradução para português de `SKILL.md` (skill `detection-and-logging-coverage`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

A prevenção acaba falhando em algum momento; por isso, a verdadeira pergunta é se o ambiente consegue ver o atacante depois que ele entra. Esta skill mede a detecção com honestidade: quais fontes de logs existem, quais faltam, se o SIEM/EDR realmente as recebe e gera alertas com base nelas, e quanto da matriz ATT&CK está de fato coberto, e não apenas licenciado.

**Pré-requisitos:** o escopo foi aprovado, as fontes de logs, os tenants de SIEM/EDR e os repositórios de detecção dentro do escopo estão indicados em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. Revisar a configuração de logs, os pipelines e o conteúdo de detecção é Nível 1 (somente leitura, autônomo). Gerar telemetria real para testar uma detecção é intrusivo e pertence a `adversary-emulation-and-attack-mapping`, no Nível 2 (aprovação humana explícita). Nunca desative o registro de logs, nunca apague logs e nunca realize ações destrutivas ou de exfiltração (Proibido em qualquer nível).

## Inventariar as fontes de logs e encontrar as lacunas

- Enumere as fontes por domínio: endpoints (EDR, Sysmon, PowerShell/script-block), Active Directory e identidade (logs de segurança dos DCs, logs de entrada/auditoria do Entra), nuvem (auditoria do plano de controle e do plano de dados) e rede (firewall, DNS, proxy, NetFlow).
- Para cada uma, confirme que está ativada, encaminhada, interpretada (parsing) e retida por um período útil. Uma fonte que registra localmente mas nunca chega ao SIEM é um ponto cego.
- Sinalize as lacunas clássicas: sem registro de linha de comando/processos, registro do PowerShell desligado, DNS e proxy não capturados, trilhas de auditoria da nuvem desativadas ou com retenção curta.

## Avaliar o SIEM/EDR e a qualidade das regras de detecção

- Confirme que a ingestão realmente chega e pode ser consultada; verifique o parsing para que os campos sejam utilizáveis, e não blocos brutos. Um parsing com defeito anula silenciosamente boas regras.
- Revise o conteúdo de detecção quanto à cobertura e à qualidade: as regras estão mapeadas para técnicas do ATT&CK, ajustadas contra falsos positivos e enviam alertas para uma fila monitorada?
- Distinga "existe uma regra" de "a regra dispararia e seria triada". A fadiga de alertas e as filas não monitoradas são achados por si sós.

## Pontuar a cobertura em relação ao ATT&CK

- Monte um mapa de calor de cobertura das táticas/técnicas do ATT&CK relevantes para o ambiente, ponderando pelo comportamento provável do adversário em vez da contagem bruta.
- Ferramentas ilustrativas, executadas pela equipe: Sigma / sigma-cli (regras de detecção portáteis e revisáveis), MITRE ATT&CK Navigator (mapas de calor de cobertura), DeTT&CT (pontuação de fontes de dados e de detecção), Wazuh (SIEM/XDR aberto para telemetria de referência). Registre a ferramenta + versão; elas apoiam a revisão, não atacam nada.
- Combine com `adversary-emulation-and-attack-mapping`: emule uma técnica e confirme aqui se a fonte de logs a capturou e se a detecção disparou.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (contagens mascaradas de fontes/hosts, tenant), evidência (trecho de configuração, pontuação de cobertura ou ID da ferramenta mais a sua observação), impacto no negócio (o que um atacante poderia fazer sem ser visto), remediação (ativar a fonte, corrigir o encaminhamento/parsing, adicionar ou ajustar a detecção) e referências de frameworks (IDs de técnicas do MITRE ATT&CK, NIST CSF 2.0 Detect, CIS Controls 8 "Audit Log Management" e 13 "Network Monitoring and Defense", registro e auditoria de eventos do NZISM).

## Execute com o Axoltek

O Axoltek ajuda de três formas: escreve rascunhos de regras de detecção para cada achado quando gera o relatório, tem um canário de Nível 3 que verifica se um comando inofensivo é registrado e gera alerta, e mapeia os achados para os frameworks que você escolher. Ele não se conecta ao seu SIEM ou EDR e nunca implanta uma regra.

**Caminho na GUI (inicie o painel com `tools/easy-run.ps1 -Gui`):**

1. Cartão **"04 · Entregáveis & Central Executiva"** (rótulo `gui.card_deliverables`, ajuda `deliverables`) → **"Relatório Técnico em Markdown"** (rótulo `gui.deliv_md`): inclui as regras de detecção Sigma e de SIEM geradas ao lado dos achados.
2. **"Frameworks in the report"** (rótulo `wiz.fw_title`, ajuda `frameworks`): escolha os frameworks para os quais os achados são mapeados. Isso mostra como os achados se relacionam com os controles. Não é uma certificação, uma auditoria nem um parecer de conformidade.
3. **"Auditor evidence pack"** (rótulo `wiz.pack_title`, ajuda `auditorpack`): um zip para o seu auditor com o escopo, o método, os achados mapeados e impressões digitais das evidências que revelam qualquer adulteração.
4. Para testar se o registro de logs funciona de ponta a ponta, use a tarefa de Nível 3 `T3-PURPLE-TELEMETRY-01` (cartão **"02 · Nível de Execução & Governança"**, ajuda `tier.tasks`). Esse passo pertence a `adversary-emulation-and-attack-mapping`.
5. O cartão **"Ferramentas de Segurança"** (rótulo `gui.card_tools`, ajuda `tools`) pode instalar as ferramentas de revisão citadas acima (sigma-cli, ATT&CK Navigator, DeTT&CT, Wazuh).

**CLI:**

```powershell
# Gerar o relatório; isso também grava as regras de detecção e o grafo de ataque
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Pacote de evidências para o auditor com os achados mapeados
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

O pacote de regras Agentic Intrusion integrado e a identificação (fingerprinting) de scanners de IA nos logs são tratados por `detection-as-code-and-sigma`.

**Onde ficam os resultados (pasta do trabalho):**

- `assets/detections/sigma/<finding-id>.yml`: uma regra Sigma portátil por achado.
- `assets/detections/sentinel/<finding-id>.kql` e `assets/detections/splunk/<finding-id>.spl`: a mesma regra como consultas do Microsoft Sentinel e do Splunk.
- `assets/remediation/`: scripts de correção para revisar antes de executar (nunca executados automaticamente).
- `report/auditor-evidence-pack.zip`: o pacote do auditor (caminho padrão).

**Nível:** gerar relatórios, regras e o pacote é Nível 1 (nada toca um alvo). Gerar telemetria real é Nível 3 no Axoltek.

**Como verificar o resultado:**

- Conte os arquivos em `assets/detections/sigma/`: deve haver um por achado.
- Trate cada regra gerada como um **rascunho**. Leia-a, teste-a em um workspace de SIEM fora de produção e ajuste-a antes que alguém a implante. Uma regra gerada não prova que a cobertura existe.
- Informe cobertura apenas para regras que foram implantadas, dispararam em um teste e chegaram a uma fila monitorada.

## Salvaguardas

- Somente leitura do início ao fim: revise a configuração e o conteúdo; nunca desative o registro de logs, apague logs nem altere regras de detecção em produção durante a avaliação.
- Não exporte logs brutos para fora do local; trabalhe no próprio local ou com amostras mascaradas combinadas, e trate qualquer segredo capturado conforme `safety-ruleset` (mascarar, nunca colar).
- Gerar telemetria de teste é Nível 2: passe para `adversary-emulation-and-attack-mapping`. Registre cada ação em `activity-log.md`; escale os passos duvidosos via `engagement-orchestrator`.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `gui.deliv_md` | Technical Markdown Report | Relatório Técnico em Markdown |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `gui.card_tools` | Security Tools | Ferramentas de Segurança |
<!-- labels:end -->
