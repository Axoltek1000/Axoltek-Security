<!-- translation: lang=pt source=plugins/network-assessment/skills/asset-discovery/SKILL.md source-sha256=4ef245af7427 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Descoberta de ativos

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Não é possível avaliar, corrigir ou defender aquilo que você não sabe que possui. A descoberta estabelece a realidade de base — cada host, serviço e interface exposta — da qual dependem todas as skills seguintes. Um inventário que deixa de fora, sem avisar, uma sub-rede ou um equipamento esquecido produz uma avaliação que parece segura de si e está errada.

**Pré-requisitos:** escopo aprovado, faixas e contas de nuvem no escopo listadas em `engagement/scope.md` e trabalho sob o `safety-ruleset` (o inventário passivo e a descoberta ativa a uma taxa segura são Nível 1; qualquer coisa intrusiva é Nível 2).

## Comece de forma passiva — concilie as fontes oficiais

1. **Obtenha primeiro os repositórios de referência.** Concessões DHCP, zonas DNS internas, objetos de computador do Active Directory e a CMDB dão a lista do que "deveria existir" sem tocar em um único host.
2. **Acrescente os inventários de nuvem.** AWS Config / Resource Explorer, Azure Resource Graph, GCP Asset Inventory, além de quaisquer registries de SaaS e de contêineres. Os ativos de nuvem são os que mais provavelmente divergem da CMDB local.
3. **Cruze as fontes; não confie em nenhuma delas sozinha.** Cada repositório erra em uma direção diferente — o DHCP mostra dispositivos temporários, a CMDB mostra dispositivos já desativados. As diferenças entre as fontes são, elas próprias, achados.

## Depois, a descoberta ativa — verifique o que realmente existe

1. **Descoberta de hosts a uma taxa aprovada.** Varra as faixas no escopo em busca de hosts ativos (sondas ICMP, ARP, TCP/UDP). Respeite a intensidade máxima e as janelas de congelamento de mudanças definidas no arquivo de escopo.
2. **Varredura de portas e serviços.** Enumere as portas TCP/UDP abertas e os serviços em escuta. Ferramentas (executadas pela equipe, exemplos): `nmap` para detecção cuidadosa de serviços/versões, `masscan` para varreduras amplas e pouco detalhadas a uma taxa limitada.
3. **Identifique o sistema operacional e as versões dos serviços.** Registre o produto, a versão e o banner. Esses dados alimentam diretamente `vulnerability-scanning` e `patch-and-eol-review`, por isso a precisão importa mais do que a velocidade.
4. **Procure os dispositivos não gerenciados.** Qualquer host ativo que não esteja no AD/CMDB/inventário de nuvem é candidato a dispositivo não autorizado, TI paralela ou esquecido — sinalize-o. É aí que a exposição real se esconde.

## Montar o inventário

Escreva o inventário consolidado em `engagement/assets/`: host, endereços descobertos (mascarados conforme o escopo exigir), serviços abertos e versões, identificação do sistema operacional, em que fonte(s) oficial(is) apareceu e uma marcação gerenciado/não gerenciado/desconhecido. Registre a cobertura com honestidade — quais faixas eram acessíveis, quais não eram e por quê.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (contagens mascaradas), evidência (quais fontes discordaram, detalhes da varredura), impacto no negócio, correção (colocar sob gerenciamento, desativar ou documentar) e referências de frameworks (corresponde ao CIS Control 1 "Inventory of Enterprise Assets" e ao Control 2 "Inventory of Software Assets", gestão de ativos do NZISM, NIST CSF Identify). Passe os detalhes de versões e de fim de vida para `vulnerability-scanning` e `patch-and-eol-review`; os pontos de entrada não gerenciados na rede para `internal-network-pentest`. Coordene o escopo através do `engagement-orchestrator`.

## Salvaguardas

- Mantenha a descoberta ativa na taxa aprovada; recue imediatamente se um host ou link frágil tiver dificuldades. Segmentos frágeis/OT são varridos com cuidado e apenas com aprovação (Nível 2).
- A coleta passiva só toca em sistemas que você está autorizado a consultar; não vá além das contas ou faixas do escopo.
- Registre cada varredura ativa em `activity-log.md`, com hora, faixa e taxa, para que qualquer impacto possa ser rastreado.
- Informe as lacunas de cobertura como lacunas — nunca apresente um inventário parcial como completo.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. **01 · Escopo & Engajamento** (chave de rótulo `gui.card_scope`, id de ajuda `scope`): introduza as faixas no escopo e aplique a autorização. O Axoltek nunca alarga o escopo por conta própria. Os hosts ativos que encontra fora do escopo aparecem em **Propostas de Escopo Pendentes** (`gui.proposals_title`, id de ajuda `scope.proposals`) e não são varridos até que uma pessoa os aceite.
2. Escolha um **Perfil de Velocidade da Verificação** (`gui.lbl_scan_profile`, id de ajuda `ai.profile`): Quick, Standard (padrão) ou Deep. O Deep dá o detalhe mais completo de serviços e versões.
3. Pressione **Executar Avaliação de Segurança** (`gui.btn_run`, id de ajuda `run.controls`). A parada de emergência na mesma linha interrompe todas as varreduras.
4. **Inventário mais profundo (opcional, Nível 2).** O cartão **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`) faz login nos hosts Windows e Linux que o proprietário aprovou por escrito e lê o software instalado e as configurações de segurança. Ele só aparece como útil quando o ambiente precisa dele: uma rede doméstica sem domínio recebe apenas uma nota simples. Consulte `credentialed-host-collection`.

**CLI.** Execute a partir da raiz do repositório; os módulos `python -m` são executados a partir da pasta `tools`.

| Tarefa | Comando |
|---|---|
| Execução guiada de Nível 1 (descoberta, varredura de serviços, achados, relatório) | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| Pré-visualizar sem varrer | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| Runner diretamente | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| Um comando protegido | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| Decidir as propostas de escopo | `./tools/Resolve-ScopeProposal.ps1` |
| Classificar o ambiente (offline) | `python -m axoltek.discovery.environment_profile ../engagement` |
| Identificar roteadores, impressoras, câmeras, NAS (offline) | `python -m axoltek.patch.device_fingerprint ../engagement` (opcional `--oui <file>`) |

**Onde ficam os resultados (pasta do engajamento).**

- `assets/inventory.json`: o inventário normalizado de hosts e serviços que todas as etapas seguintes leem.
- `assets/environment-profile.json`: doméstico, domínio, nuvem ou híbrido, e porquê.
- `assets/software-inventory.json` e `assets/host-config.json`: apenas depois de uma execução com credenciais; as entradas de WinRM e SSH são combinadas pelo endereço IP.
- `evidence/`: a saída bruta dos scanners (por exemplo o XML do nmap) e `evidence/evidence-manifest.jsonl`.
- `scope-proposals.json`, `activity-log.md` e `findings/F-DEV-*.md` para os dispositivos de rede.

**Nível.** O inventário passivo e a descoberta a uma taxa segura são Nível 1. Fazer login nos hosts (coleta com credenciais) é Nível 2 e exige um registro de autorização escrito no `scope.json`. Nunca peça ao usuário para digitar uma senha, uma chave ou uma frase secreta no chat: o assistente da GUI recolhe os dados de login para uma única execução e nunca os salva.

**Como verificar.** Abra `assets/inventory.json` e compare o número de hosts com as fontes oficiais. Leia `activity-log.md` para ver cada varredura (hora, faixa, taxa). O relatório lista as lacunas de cobertura; uma faixa que estava inacessível precisa aparecer como lacuna, nunca como limpa.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.proposals_title` | PENDING SCOPE PROPOSALS | PROPOSTAS DE ESCOPO PENDENTES |
| `help.scope.proposals.title` | Pending Scope Proposals | Propostas de Escopo Pendentes |
| `gui.lbl_scan_profile` | Scan Speed Profile | Perfil de Velocidade da Verificação |
| `help.ai.profile.title` | Scan Speed Profile | Perfil de Velocidade da Verificação |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `help.cred.wizard.title` | Look inside your computers | Olhar dentro dos seus computadores |
<!-- labels:end -->
