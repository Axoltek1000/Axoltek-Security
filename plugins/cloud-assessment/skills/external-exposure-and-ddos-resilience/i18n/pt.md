<!-- translation: lang=pt source=plugins/cloud-assessment/skills/external-exposure-and-ddos-resilience/SKILL.md source-sha256=e0786a7d1de3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Exposição externa e resiliência a DDoS

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

O que está voltado para a internet é a primeira coisa que um atacante vê. Esta skill inventaria, sem ser intrusiva, a superfície de ataque externa da própria organização e depois avalia se o seu perímetro *sobreviveria* a uma inundação volumétrica ou na camada de aplicação — avaliado inteiramente pela revisão da arquitetura e da configuração, sem gerar carga.

**Pré-requisitos:** escopo aprovado, domínios/faixas de IP/serviços no escopo listados em `engagement/scope.md` e trabalho sob o `safety-ruleset`. O reconhecimento passivo e a revisão somente leitura de configuração/arquitetura são Nível 1 (autônomo). Qualquer sondagem ativa além do reconhecimento passivo (varredura de portas, interrogação de serviços) é Nível 2 (aprovação humana) e deve respeitar a política de testes do provedor. **A resiliência a DDoS é avaliada APENAS pela revisão do projeto e da configuração.** Lançar ou simular um ataque de negação de serviço, fazer testes de carga até a falha ou qualquer estresse/inundação real contra o ambiente é proibido em todos os níveis — sem exceções.

## Mapear a superfície de ataque externa (sem intrusão)

1. **Primeiro a descoberta passiva.** OSINT, logs de Certificate Transparency, DNS passivo, WHOIS e pesquisa pública para enumerar domínios, subdomínios e hosts — revelando ativos esquecidos e paralelos sem tocar neles.
2. **Serviços expostos.** A partir de fontes passivas/de registros, cataloge os serviços, portas e interfaces de gerenciamento voltados para a internet que não deveriam ser públicos. A varredura ativa de portas/serviços para confirmar é Nível 2 — obtenha aprovação e respeite as regras de testes da AWS/Azure/GCP (algumas varreduras exigem aviso prévio ao provedor).
3. **Postura de TLS/DNS/e-mail.** Versões/cifras de TLS e higiene de certificados; DNSSEC; e autenticação de e-mail — alinhamento e política de SPF, DKIM e DMARC.

## Avaliar a resiliência a DDoS (revisão de arquitetura, sem ataques)

Revise o *projeto*, comprovado pela configuração e pela documentação:

- **Absorção a montante.** Presença e cobertura de um CDN / WAF / serviço gerenciado de proteção contra DDoS (por exemplo, proteção DDoS nativa da nuvem, provedor de scrubbing) à frente das origens; distribuição anycast.
- **Proteção das origens.** Ocultação das origens (origens não resolvíveis/roteáveis diretamente), lista de permissões de IP limitada ao CDN/scrubber, e se há caminhos diretos para a origem que vazam.
- **Elasticidade e margem.** Políticas de escalonamento automático, margem de capacidade e limitação de taxa / de conexões na camada 7.
- **Processo.** Runbooks de incidentes, SLAs e caminhos de escalonamento dos provedores e failover testado — a resiliência é Responder/Recuperar, não apenas prevenir.

## Avaliar as defesas contra bots e na camada de aplicação

Cobertura das regras do WAF, limitação da taxa de requisições e defesas contra credential stuffing e scraping; postura de CAPTCHA / desafio JS. Anote os controles existentes como fatores compensatórios: firewalls de perímetro e um broker de acesso zero trust (por exemplo Zscaler) à frente das aplicações internas reduzem a exposição direta e devem ser considerados quando realmente se aplicam.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (ativo/domínio mascarado), evidência (fonte passiva ou referência de configuração/arquitetura, nunca saída de ataques), impacto no negócio, correção e referências de frameworks — NZISM; CIS Controls v8 12 (Network Infrastructure Management) e 13 (Network Monitoring and Defense); NIST CSF 2.0 Protect/Detect/Respond/Recover (resiliência); NZ PSR. Elimine duplicados pela causa raiz e marque os itens não verificados como `candidate` (plausível).

## Salvaguardas

- Nada de testes de carga até a falha, nada de DoS/estresse/inundação real, nada de simulação de botnets ou de amplificação — nunca (proibido). As conclusões sobre resiliência vêm do projeto e da configuração.
- Mantenha-se passivo por padrão; qualquer sondagem ativa é Nível 2 e está sujeita à política de testes de intrusão do provedor, com aviso quando necessário.
- Nunca envie formulários, credenciais ou dados para endpoints descobertos. Registre as etapas ativas em `activity-log.md`.
- Combine com `cloud-posture-review` para a exposição do plano de controle, obtenha o inventário de `asset-discovery`, pontue com `risk-scoring` e informe ao `engagement-orchestrator`.

## Execute com o Axoltek

O Axoltek automatiza partes do mapeamento de exposição. **A resiliência a DDoS e a bots é apenas metodologia, sem automação integrada**: o Axoltek nunca gera carga e não tem nenhuma função de estresse ou de inundação.

**1. Prove primeiro a propriedade.** O Axoltek se recusa a tocar em um endereço ou domínio público da internet, em qualquer nível, até que o operador prove que é o proprietário. A prova é um registro DNS TXT `axoltek-verify=<token>` (ou um arquivo `/.well-known/axoltek-verify.txt` em um host) e é válida por 30 dias. É esta proteção que impede que o kit de ferramentas seja usado contra sistemas de outras pessoas: nunca sugira uma forma de contorná-la.

- GUI: **Defesa contra Adversários com IA** (`aad.title`, id de ajuda `aad`) → **Verificação de propriedade (alvos públicos)** (`aad.own_title`, id de ajuda `aad.ownership`). Pressione **Criar token (se não existir)** (`aad.own_new_token`), publique o registro TXT e depois pressione **Verificar DNS TXT agora** (`aad.own_verify`).
- CLI, a partir da pasta `tools`: `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json`, depois `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json` e `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>` para ver se um alvo é permitido.
- Saída: `ownership/ownership-verification.json` na pasta do engajamento.

**2. O que é executado automaticamente.**

- *Postura de e-mail e DNS* (SPF, DMARC, seletores DKIM comuns, MTA-STS, DNSSEC) dos domínios em `inScopeDomains`, no Nível 1. Consulte `email-and-domain-security` para os detalhes e as lacunas.
- *Regras de firewall de nuvem abertas à internet* (security groups da AWS e NSGs do Azure que permitem `0.0.0.0/0` para portas de gerenciamento ou de bancos de dados) vêm dos coletores de nuvem somente leitura, no Nível 2. Consulte `cloud-control-plane-collection`.
- *A descoberta de portas e serviços* dos alvos públicos no escopo faz parte da avaliação normal depois que a propriedade é comprovada. O Axoltek permite isso no Nível 1 para alvos próprios, mas esta skill mantém a regra mais rígida acima: obtenha a aprovação explícita de uma pessoa antes de apontar uma varredura para endereços públicos e siga a política de testes do provedor de nuvem.

**3. O que não é automatizado.** A descoberta de portais esquecidos via Certificate Transparency existe apenas como uma função de biblioteca protegida, sem cliente de rede integrado e sem ponto de entrada na GUI ou na CLI; ela está descrita em `cloud-control-plane-collection`. DNS passivo, WHOIS, OSINT, a revisão de cifras TLS do perímetro, a revisão do WAF e do gerenciamento de bots e toda a revisão da arquitetura contra DDoS continuam manuais, como descrito nas seções acima.

**Nível.** Prova de propriedade e revisão passiva: Nível 1. Coleta de nuvem: Nível 2 (com credenciais). Sondagem ativa além da varredura normal de alvos próprios: Nível 2, aprovada por uma pessoa. Qualquer teste de carga ou de inundação: proibido.

**Caminho na GUI para a execução.** **01 · Escopo & Engajamento** (`gui.card_scope`, id de ajuda `scope`) → **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier`) → **Executar Avaliação de Segurança** (`gui.btn_run`) → resultados em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`).

**CLI para a execução.** A partir da pasta `tools`: `./easy-run.ps1 -Tier 1` (adicione `-ScanProfile Quick` para uma primeira passagem mais leve) e depois `./build-report.ps1 -EngagementDir <engagement>` para gerar novamente o relatório.

**Onde ficam os resultados.** `ownership/ownership-verification.json`, `assets/inventory.json` (hosts e portas descobertos), `assets/email-domain-posture.json`, `findings/` (um arquivo Markdown por achado) e `report/posture-report.html`.

**Como verificar.** `python -m axoltek.ownership.verify status --scope <engagement>/scope.json` lista cada prova como `VALID` ou `INVALID/EXPIRED`. Um alvo público sem prova válida é recusado pela proteção de varredura (a recusa aparece no log da execução). Um alvo recusado não foi avaliado: nunca o apresente como "limpo". Registre você mesmo a evidência da revisão de DDoS (diagramas de arquitetura, configurações do provedor, runbooks) em `engagement/findings/`.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Defesa contra Adversários com IA |
| `help.aad.title` | AI-Adversary Defence | Defesa contra Adversários com IA |
| `aad.own_title` | Ownership verification (public targets) | Verificação de propriedade (alvos públicos) |
| `help.aad.ownership.title` | Ownership verification | Verificação de propriedade |
| `aad.own_new_token` | Create token (if missing) | Criar token (se não existir) |
| `aad.own_verify` | Check DNS TXT now | Verificar DNS TXT agora |
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
<!-- labels:end -->
