<!-- translation: lang=pt source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Privacidade: inventário de dados pessoais, pedidos dos titulares e retenção (`privacy-dsar-pii-retention`)

> Tradução automática para português de `SKILL.md`, pendente de revisão nativa. A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Uma avaliação recolhe informações pessoais: nomes de host como o nome do notebook de uma pessoa, nomes de usuário, membros de grupos de administradores, endereços de e-mail e endereços IP. Segundo a Lei de Privacidade da NZ de 2020 (NZ Privacy Act 2020) e o GDPR, isso são informações pessoais, e quem executa a avaliação precisa cuidar delas. Esta skill ajuda em três tarefas **apenas sobre a pasta do trabalho**:

1. **Inventário**: que informações pessoais existem na pasta e quão sensíveis são.
2. **Pedidos dos titulares**: encontrar e, se for pedido, apagar os dados de uma pessoa.
3. **Retenção**: eliminar os dados brutos quando o prazo de retenção termina e guardar um registro disso.

Ela não decide se uma organização cumpre uma lei de privacidade e não é aconselhamento jurídico. Perante um pedido real de uma pessoa, o responsável de privacidade da organização decide o que entregar ou apagar e em que prazo (NZ: em geral, até 20 dias úteis; GDPR: em geral, um mês).

## Antes de começar

- Confirme qual é a pasta do trabalho e que o usuário tem autorização para tratar esses dados.
- Se o usuário não tiver certeza, trabalhe primeiro em uma **cópia**. O apagamento e a retenção alteram arquivos e não podem ser desfeitos.
- Os comandos mostram contagens e nomes de arquivos, não os próprios dados pessoais. Não mostre valores brutos de dados pessoais no chat. Se o usuário preferir que você não veja de todo o identificador de uma pessoa, deixe que ele execute os comandos no seu próprio terminal.

Ainda **não existe nenhum painel na GUI** para estas tarefas. Elas são executadas pela linha de comando. Execute os comandos Python a partir da pasta `tools/` (a raiz de importação do Python), ou defina `PYTHONPATH=tools` a partir da raiz do repositório.

## 1. Inventário de dados pessoais (somente leitura)

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| Nível | O que encontra |
|---|---|
| `TIER_1_CRITICAL` | Chaves e tokens de API, valores do tipo `password=`, números de cartões de pagamento |
| `TIER_2_HIGH` | Endereços de e-mail, números no formato do National Health Index (NHI) da NZ |
| `TIER_3_OPERATIONAL` | Endereços IP, endereços MAC |

Seja honesto sobre os limites: trata-se de uma busca por padrões. Ela **não** encontra nomes de pessoas, nomes de usuário nem nomes de host, pode confundir outros códigos com números NHI ou de cartão e ignora os arquivos `.log` e `.tsv`. Use-a como ponto de partida, não como prova de que uma pasta está limpa. Qualquer ocorrência `TIER_1_CRITICAL` significa que pode haver um segredo salvo em texto claro: informe o usuário e siga a skill `secrets-and-exposure-scanning`.

## 2. Pedido de um titular dos dados (DSAR)

**Primeiro, pesquise (somente leitura).** A pesquisa lista os arquivos que mencionam a pessoa e quantas vezes:

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

Use o identificador mais exato que tiver (endereço de e-mail completo, nome de usuário completo). A pesquisa é uma correspondência de texto que não distingue maiúsculas de minúsculas, com pelo menos 3 caracteres, por isso uma palavra curta ou comum também corresponde dentro de outras palavras. Ela só lê arquivos de texto (`.md`, `.json`, `.jsonl`, `.txt`, `.html`, `.xml`, `.yml`, `.yaml`, `.csv`, `.tsv`, `.log`); capturas de pacotes e outros arquivos binários não são pesquisados e precisam ser verificados à mão.

**Apague apenas perante um pedido confirmado.** Isto altera os arquivos no próprio lugar. Obtenha um "pode avançar" claro do usuário (Nível 2: altera dados) e mostre-lhe antes o resultado da pesquisa.

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

O que faz: substitui cada ocorrência por `[REDACTED-DSAR]` e acrescenta um comprovante a `assets/dsar-erasure-log.json` (id do comprovante, hora, operador, motivo, arquivos alterados, `complete` ou `partial`). O comprovante guarda um hash SHA-256 do identificador, não o identificador. O hash usa um sal fixo, por isso quem já conhece o identificador consegue confirmar que foi esse o apagado; trate também o registro como dados pessoais.

Avise o usuário antes de apagar:

- **Quebra as impressões digitais das evidências.** Os arquivos de evidência alterados aparecem como TAMPERED em um pacote para auditores gerado depois. Gere antes qualquer pacote para auditores de que ainda precise e anote o apagamento (id do comprovante) nas notas do trabalho.
- **Arquivos de controle.** Se a pesquisa encontrar `scope.json`, `approvals.json` ou `activity-log.md`, o apagamento altera o registro de autorização e invalida as assinaturas do operador (`scope.json.sig`). Pare e pergunte ao usuário como quer tratar esses arquivos; muitas vezes o correto é manter o registro de autorização e documentar o motivo. **O comando de apagamento não consegue ignorar arquivos. Ele reescreve todos os arquivos que a pesquisa encontrou.** Se a pesquisa encontrar `scope.json`, `scope.json.sig`, `approvals.json` ou `activity-log.md` e o usuário quiser manter o registro de autorização, **não** execute o comando de apagamento. Oculte à mão os dados dos outros arquivos listados (ou faça isso em uma cópia) e registre a decisão e o que foi alterado nas notas do trabalho.
- **Resultados parciais.** `status: partial` lista os arquivos que não puderam ser reescritos (não são texto UTF-8 / UTF-16). Esses precisam de apagamento manual.
- **Cópias noutros lugares.** Relatórios enviados, pacotes para auditores, pacotes de encerramento, backups e o histórico de sincronização na nuvem ficam fora da pasta. Liste-os para que o usuário trate deles.

## 3. Aplicação da retenção

O prazo de retenção é registrado quando um trabalho é criado (`tools/new-engagement.ps1 -RetentionDays <n>`, 90 por padrão, escreve `retention.json`).

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` pode ser a pasta de um trabalho ou uma pasta que contém vários trabalhos. O script precisa de `uv` no PATH (executa o Python através do ambiente de execução do projeto, com hashes bloqueados). Não use apóstrofos em `-Operator` nem no caminho da pasta.

O que a aplicação faz, para que você possa explicá-lo com verdade:

- Elimina apenas os arquivos de captura brutos em `evidence/` e `assets/`: `*.pcap`, `*.cap`, `*.dmp`, `*.raw` e os nomes que contêm `unmasked`. Os achados, os relatórios, o registro de atividade e o resto da pasta são mantidos. Para remover o trabalho inteiro, use o procedimento de encerramento (`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`; veja o guia de tratamento de dados).
- Escreve `retention-destruction-record.json`: o que foi eliminado, os arquivos que não puderam ser eliminados e os hashes SHA-256 do relatório, do manifesto de evidências e do escopo que foram mantidos. O campo `tombstone_signature` é uma simples impressão digital SHA-256, **não** uma assinatura criptográfica; não o descreva como assinado.
- Eliminar um arquivo é uma eliminação lógica. A Lixeira, o histórico de versões na nuvem, os restos em discos SSD e os backups continuam a precisar dos passos manuais do guia de tratamento de dados.

**Limitação conhecida (informe o usuário).** O script lê a data-limite de destruição de `scope.json` (`retention.destroyBy`, `retention.retentionDays` ou `destroyBy`). Ele **ainda não** lê `retention.json`, que é onde `new-engagement.ps1` a escreve. Se `scope.json` não tiver data, o script usa `createdAt` / `startDate` ou, na falta destes, a hora da última modificação da pasta, mais 90 dias. Com essa alternativa baseada na hora da pasta, a data avança sempre que um arquivo é adicionado ou removido na pasta principal do trabalho, por isso um trabalho pode ficar ACTIVE indefinidamente e uma simulação pode mostrar uma data posterior à do dia anterior. Até que o script leia `retention.json`, acrescente `"retention": {"destroyBy": "<date from retention.json>"}` a `scope.json` (isto altera `scope.json`, por isso a assinatura do operador precisa ser refeita) ou acompanhe a data à mão. Compare sempre as datas da simulação com `retention.json` antes de aplicar a retenção. Para verificar diretamente a data de um trabalho:

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Executar com o Axoltek

**Caminho na GUI.** Ainda nenhum; apenas linha de comando (veja acima). O pacote para auditores da GUI (skill `auditor-evidence-pack`) deixa de fora os arquivos de evidência por padrão, o que mantém os dados pessoais fora do que você envia.

**Linha de comando.** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` executa a verificação de retenção. Sem `-DryRun:$false` é apenas uma simulação: mostra cada trabalho, os dias restantes e quantos arquivos seriam apagados, sem apagar nada. O script precisa do PowerShell 7 e do `uv` (veja a seção 3).

**Onde ficam os resultados.** O inventário e a pesquisa só mostram os resultados na tela. O apagamento escreve `<engagement>/assets/dsar-erasure-log.json` (ou um novo registro com data, se o anterior não puder ser lido). A retenção escreve `<engagement>/retention-destruction-record.json`.

**Nível.** O inventário, a pesquisa e a simulação da retenção são de Nível 1 (somente leitura, locais). O apagamento e a aplicação da retenção alteram ou eliminam dados locais, por isso trate-os como Nível 2: apresente exatamente o que vai mudar e espere um "pode avançar" explícito. Nenhum deles toca na rede ou em um alvo.

**Como verificar o resultado.** Depois de um apagamento, execute de novo a pesquisa: não deve encontrar nada. Depois de aplicar a retenção, abra `retention-destruction-record.json` e confirme que `purge_failures` está vazio.

## Regras

- Apenas dados do trabalho. Nunca pesquise, copie nem apague dados nos sistemas do cliente com estas ferramentas.
- No chat, mostre contagens e nomes de arquivos, nunca dados pessoais brutos.
- O apagamento e a aplicação da retenção exigem confirmação explícita, depois de uma pesquisa ou de uma simulação.
- Nunca descreva o resultado como uma decisão de conformidade legal.
- Modelos para a documentação: `docs/templates/dpia_template.md`, `docs/templates/gdpr_art30_record.md` e `docs/templates/nz_privacy_act_breach_procedure.md`.

Mais detalhes: [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (seções 2, 4 e 5) e [docs/LEGAL.md](../../../../../docs/LEGAL.md).

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
<!-- labels:end -->
