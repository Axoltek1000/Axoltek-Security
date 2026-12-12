<!-- translation: lang=pt source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Benchmark de maturidade

> Tradução para português de `SKILL.md` (skill `maturity-benchmark`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Uma lista de achados diz o que está quebrado. Um benchmark diz à liderança **onde a organização está em relação a um padrão reconhecido e o que é preciso para fechar a lacuna**: algo sobre o qual um executivo pode agir e acompanhar ao longo do tempo.

## Frameworks de referência

Use os frameworks relevantes para a organização. Para uma agência do governo da Nova Zelândia, comece pelos dois primeiros:

- **NZISM** (NZ Information Security Manual): a base dos controles de segurança da informação do governo da Nova Zelândia.
- **NZ PSR** (Protective Security Requirements): mandato de governança, segurança de pessoal, física e da informação.
- **CIS Controls v8**: 18 controles, bons para uma base técnica concreta e priorizada (Implementation Groups IG1–IG3).
- **ASD Essential Eight**: oito mitigações com um modelo de maturidade de 0 a 3; um painel de pontuação excelente, direto e compreensível para a diretoria (correções, MFA, controle de aplicações, restrição de administradores, reforço de macros/Office, backups).
- **NIST CSF 2.0**: seis funções (Govern, Identify, Protect, Detect, Respond, Recover) para uma narrativa em nível de gestão.

Associe cada achado a pelo menos um ID de controle dos frameworks em uso (registre-o em `framework_refs` do achado). A ausência também importa: um controle que o padrão exige e do qual você não encontrou evidência é, por si só, uma lacuna.

### Visões de lacunas por framework (indicadores de alinhamento, não certificação)

Além da pontuação de maturidade por domínio, o Axoltek pode associar os achados e os resultados das verificações aos controles de um framework e mostrar uma **visão de lacunas** para cada um. As chaves exatas dos frameworks são:

| Chave | Framework |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022 (Anexo A mais as cláusulas 4-10) |
| `SOC2-TSC` | SOC 2 Trust Services Criteria |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0 (também o "eixo" pelo qual os outros frameworks se ligam) |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 (os princípios de privacidade vieram para cá de `NZISM-NZPA`) |
| `GDPR` | GDPR da UE |
| `MX-LFPDPPP-2025` | LFPDPPP 2025 do México |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA Security Rule |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | NZ Protective Security Requirements |

Cada linha de controle recebe exatamente uma situação. Explique-as ao usuário em palavras simples:

- **Lacuna observada**: um achado ou uma verificação reprovada aponta diretamente para este controle.
- **Nenhuma lacuna observada no escopo testado**: as verificações associadas foram executadas e aprovadas. Isso não significa que o controle esteja "atendido" para toda a organização.
- **Apenas evidência técnica**: parte do controle pode ser testada, e essa parte foi aprovada. O resto depende de pessoas, políticas ou documentação.
- **Nenhum achado registrado (cobertura desconhecida)**: há verificações associadas, mas não há registro de que tenham sido executadas.
- **Não avaliado**: nada nesta execução o testou.
- **Fora da varredura técnica - a organização deve apresentar evidências**: um scanner não consegue testá-lo (por exemplo, uma política ou uma fechadura física).
- **Não avaliado: nenhum host no escopo está marcado como ambiente de dados do titular do cartão** (apenas PCI): nenhum host dentro do escopo está marcado como parte do ambiente de dados do titular do cartão (`reporting.cde` em `scope.json`).

Regras de honestidade que a ferramenta aplica e que você deve manter nas suas próprias palavras:

- Apenas a evidência **direta** define uma situação. As linhas "Possivelmente relacionado (via o eixo do NIST CSF)" são mostradas como contexto e nunca alteram uma situação.
- **Não há porcentagem de conformidade.** O único número é a *cobertura técnica*: a parcela dos controles tecnicamente avaliáveis que foram realmente testados.
- Nunca escreva "em conformidade", "certificado", "atestado", "relatório SOC 2", "varredura ASV" ou "SoA". Uma visão de lacunas é um indicador de alinhamento, não uma auditoria, uma certificação nem um parecer de conformidade. As visões de PCI também dizem que não são uma varredura ASV nem uma avaliação de QSA.
- Os títulos dos controles e os textos das regras são, hoje, dados em inglês. Estão previstos títulos traduzidos por controle nos arquivos de dados; até lá, o relatório mostra o título em inglês ao lado da interface traduzida.

## Pontuação de maturidade por domínio

Pontue cada domínio em uma escala simples e defensável de 0 a 5 (ou reutilize a escala 0–3 do Essential Eight quando couber). Mantenha a rubrica no relatório para que as pontuações sejam reproduzíveis:

| Nível | Significado |
|---|---|
| 0 | Ausente: o controle não existe. |
| 1 | Inicial: improvisado, inconsistente, sem documentação. |
| 2 | Em desenvolvimento: parcialmente implantado, restam lacunas. |
| 3 | Definido: implementado e documentado na maior parte do ambiente. |
| 4 | Gerenciado: aplicado de forma consistente, medido, exceções acompanhadas. |
| 5 | Otimizado: melhorado continuamente, testado (por exemplo, red/purple team), automatizado. |

Domínios sugeridos: Identidade e acesso, Rede e segmentação, Gestão de vulnerabilidades e correções, Endpoints e dispositivos, Nuvem e SaaS, Exposição externa e resiliência a DDoS/bots, Logs/detecção e resposta, Backup e recuperação, Governança e políticas. Derive a pontuação de cada domínio dos seus achados (um achado Crítico limita o domínio a um nível baixo) e das evidências positivas de controles que funcionam.

## Resultado

1. **Painel de pontuação**: uma tabela de domínio × nível atual × nível-alvo, mais a linha do Essential Eight (0–3) e a cobertura dos IG do CIS. É o benchmark que a liderança acompanha trimestre a trimestre.
2. **Principais lacunas para chegar ao nível corporativo**: as ações específicas e priorizadas que elevam os domínios mais baixos, ligadas aos achados que as comprovam e a um controle de framework. Formule como "para levar Identidade de 2→3, faça X, Y, Z."
3. **Como é o "bom"**: uma breve descrição do estado-alvo para cada domínio fraco, para que a equipe conheça o destino, e não apenas o próximo passo.

## Regras

- Seja honesto quanto à cobertura: pontue apenas os domínios que o trabalho realmente avaliou; marque o resto como "não avaliado" e não sugira uma pontuação que você não consegue sustentar.
- Um benchmark é um retrato de um momento: date-o e registre o escopo que ele reflete, para que a próxima avaliação seja uma comparação justa.
- Ligue cada melhoria recomendada a um controle e a um achado; evite conselhos genéricos que a equipe não consiga rastrear até uma evidência.
- Os resultados com credenciais (Nível 2, coletados com um login WinRM ou SSH) contam como evidência mais forte do que suposições baseadas em banners. Um achado marcado como *confirmed (credentialed)* pode limitar um domínio; uma correspondência *potential* (banner de versão) deve ser descrita como "possível" até ser confirmada ou descartada.

## Execute com o Axoltek

- **GUI:** o painel de pontuação de maturidade faz parte de todo relatório. Execute a avaliação (`gui.btn_run`, "Executar Avaliação de Segurança"; id de ajuda `run.controls`) e depois abra o cartão `gui.card_deliverables` ("04 · Entregáveis & Central Executiva"; id de ajuda `deliverables`). Para escolher quais frameworks recebem uma visão de lacunas, use a seção `wiz.fw_title` ("Frameworks in the report"; id de ajuda `frameworks`) no mesmo cartão, marque os frameworks, clique em `wiz.fw_save` ("Save framework choice") e execute ou gere o relatório de novo. A escolha é salva em `scope.json` como `reporting.frameworks`. Depois que o escopo é assinado, a GUI não o altera; escolha os frameworks antes de assinar ou passe `--frameworks` na linha de comando.
- **CLI** (PowerShell, a partir da raiz do repositório, depois de `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Gerar o relatório de novo com visões de lacunas para os frameworks escolhidos (chaves da tabela acima)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Ou o wrapper do PowerShell (usa reporting.frameworks de scope.json)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Apenas os fatos, sem HTML: grava report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  Uma chave de framework desconhecida interrompe o comando com o código de saída 2 e indica a chave.
- **Onde ficam os resultados:** `report/posture-report.html` e `.md` (painel de pontuação, linha do Essential Eight, uma visão de lacunas por framework) e `report/report-model.json` (`maturity_scorecard`, `gap_views`, `selected_frameworks`).
- **Nível:** nenhum necessário. A pontuação apenas lê arquivos que já estão na pasta do trabalho e nunca contata um alvo.
- **Verificar o resultado:** abra `report/report-model.json` e confirme que os domínios que a execução não testou têm pontuação nula ("Não avaliado"), que cada visão de lacunas traz o rótulo "Indicador de alinhamento, não certificação" e que `selected_frameworks` lista o que você pediu.
- **Limite conhecido:** `tools/Compare-Engagement.ps1` ainda lê a maturidade de `report/maturity.json`, que o gerador de relatórios atual não grava. Até que isso seja corrigido, a linha de maturidade trimestre a trimestre em uma comparação mostra "n/a"; cite a maturidade a partir de `report/report-model.json`.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `wiz.fw_save` | Save framework choice | Salvar a escolha de frameworks |
<!-- labels:end -->
