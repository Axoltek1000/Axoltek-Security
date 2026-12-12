<!-- translation: lang=pt source=plugins/purple-team/skills/password-and-credential-audit/SKILL.md source-sha256=ec8798128a43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Auditoria de senhas e credenciais

> Tradução para português de `SKILL.md` (skill `password-and-credential-audit`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

A política de senhas diz o que é permitido; uma auditoria de credenciais diz o que as pessoas realmente escolheram. Ao quebrar offline extrações de hashes autorizadas, esta skill mede a fraqueza real (quantas senhas caem rapidamente, quanto há de reutilização e de senhas sazonais fáceis de adivinhar) e a informa como estatísticas que impulsionam o MFA e mudanças de política, nunca como uma lista com a senha de alguém.

**Pré-requisitos:** o escopo foi aprovado, a fonte das credenciais (por exemplo, o NTDS.dit do AD ou um dump de hashes aprovado) e o seu processo de extração autorizado estão indicados em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. **Esta skill é Nível 2 do início ao fim**: tanto obter os hashes quanto quebrá-los exigem aprovação humana explícita. A extração deve seguir apenas o processo aprovado e documentado. Exfiltrar material do NTDS/credenciais, guardar ou colar texto em claro, ou quebrar hashes em sistemas compartilhados/em rede é Proibido em qualquer nível. Trate todo o material conforme `safety-ruleset`: mascarar, nunca guardar nem colar texto em claro, destruir após o trabalho.

## Obter os hashes por um processo aprovado

- Obtenha hashes apenas pelo método aprovado e documentado, com um aprovador identificado e um ticket. Não improvise extrações nem copie bases de dados de origem além do escopo combinado.
- Leve o material para o sistema de análise offline pelo canal combinado; registre a cadeia de custódia. Nunca envie por e-mail, faça upload nem deixe arquivos do NTDS/hashes em sistemas de uso geral.

## Quebrar offline em um sistema isolado aprovado

- Quebre hashes apenas em um sistema aprovado, isolado, offline e dedicado ao trabalho: fisicamente isolado (air-gapped) ou estritamente segmentado, com disco criptografado e acesso controlado.
- Ferramentas executadas pela equipe: Hashcat e John the Ripper para testar a força com listas de palavras, regras e máscaras. Registre a ferramenta + versão e o conjunto de regras usado.
- O objetivo é medir a fraqueza, não recuperar contas: pare assim que as estatísticas forem representativas; não é preciso quebrar todos os hashes.

## Relatar conforme a política de divulgação

As estatísticas são o resultado padrão e o mais seguro; divulgar os valores reais das senhas é uma escolha deliberada e configurada (`scope.reporting.credentialDisclosure`). Mostrar que contas reais, até de administradores, usam `Password1` é uma forma legítima e poderosa de elevar o nível interno; por isso, esta skill permite isso com salvaguardas.

- **`masked`** (padrão): relate apenas agregados: porcentagem quebrada por faixas de tempo, reutilização entre contas, padrões fracos/sazonais/de teclado e fraqueza concentrada em contas privilegiadas ou de serviço. Nenhum texto em claro em lugar algum.
- **`values`**: mostra também os *valores* reais das senhas fracas/comuns, com a frequência e o contexto de privilégio; por exemplo, "`Password1`: 14 contas, incluindo 2 Domain Admins; `Winter2026!`: 9 contas". Isso transmite a mensagem sem se tornar uma lista de logins: **os valores nunca são associados a nomes de usuário/identidades específicos.** O relatório deve trazer a sua classificação e ter acesso controlado.
- **`full`**: texto em claro associado a contas específicas. Só é produzido como um **anexo de remediação separado, criptografado e com acesso controlado** (não o relatório principal), apenas com `disclosureApprovedBy` preenchido, entregue à equipe de identidade para orientar as redefinições e destruído com segurança após a remediação.

Seja qual for o modo: prefira divulgar valores apenas depois que uma **redefinição estiver agendada/forçada** (`requireResetBeforeDisclosure`), para que qualquer senha exposta já esteja inutilizada; e verifique a exposição em listas de senhas vazadas com um método que preserve a privacidade (API de intervalo com k-anonimato do HIBP Pwned Passwords: envie um prefixo do hash, nunca um hash completo nem a senha). Encaminhe a fraqueza de contas privilegiadas/de serviço para `active-directory-review`, para a separação em camadas (tiering) e a remediação com gMSA.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (contagens mascaradas da população de contas, nunca identidades com senhas), evidência (estatísticas agregadas, taxas de quebra, métricas de reutilização; nenhum texto em claro), impacto no negócio, remediação (exigir MFA, política de frases-senha, bloquear senhas vazadas, gMSA) e referências de frameworks (ASD Essential Eight "Multi-factor authentication", CIS Controls 5 e 6, controles de autenticação e de senhas do NZISM, orientações de senhas do NIST SP 800-63B). Faça referência cruzada a `active-directory-review`.

## Execute com o Axoltek

O Axoltek tem uma tarefa de Nível 2 integrada para esta skill, `T2-CRED-AUDIT-01`. É uma verificação leve, não uma sessão completa de quebra de senhas. Deixe claro para o usuário o que ela faz e o que não faz.

**O que `T2-CRED-AUDIT-01` verifica, no computador que executa o Axoltek:**

- o comprimento mínimo da senha (referência: 14 caracteres ou mais);
- se o WDigest mantém senhas em texto claro na memória;
- se o Windows LAPS está configurado;
- contas locais ativas que não exigem senha.

Se uma extração de hashes autorizada tiver sido colocada em `evidence/credential-hashes.txt` na pasta do trabalho, a tarefa também compara os hashes NTLM com uma pequena lista integrada de senhas muito comuns (vazia, `password`, `admin`, `123456` e mais algumas). Ela **não** executa o Hashcat nem o John the Ripper; apenas informa se estão instalados. Uma auditoria completa de força continua sendo um passo da equipe no sistema isolado aprovado, como descrito acima.

**Caminho na GUI (inicie o painel com `tools/easy-run.ps1 -Gui`):**

1. Cartão **"02 · Nível de Execução & Governança"** (rótulo `gui.card_tier`, ajuda `tier`): escolha o Nível 2.
2. **"Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão)"** (rótulo `gui.legend_t2`, ajuda `tier.tasks`): marque `T2-CRED-AUDIT-01` apenas quando a aprovação o cobrir.
3. O cartão **"Ferramentas de Segurança"** (rótulo `gui.card_tools`, ajuda `tools`) pode instalar o Hashcat e o John the Ripper. Eles são oferecidos com um aviso de uso autorizado. Instale-os apenas no sistema isolado aprovado.
4. Leia o resultado no cartão **"04 · Entregáveis & Central Executiva"** (rótulo `gui.card_deliverables`, ajuda `deliverables`).

**CLI:**

```powershell
./tools/easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-CRED-AUDIT-01"
./tools/build-report.ps1 -EngagementDir ./engagement
```

**Onde ficam os resultados (pasta do trabalho):** o registro da tarefa fica em `assets/tier23-validation-results.json`, e os relatórios gerados em `report/`.

**Nível:** Nível 2 (um aprovador identificado). A própria extração de hashes continua precisando do seu próprio processo de extração aprovado e documentado.

**Como verificar o resultado, e limites conhecidos:**

- O resultado é `GAP_CONFIRMED` ou `CONTROL_VERIFIED` apenas para as verificações que realmente foram executadas. Um resultado limpo significa apenas "nenhuma das poucas senhas comuns integradas coincidiu", não "as senhas são fortes".
- **Limite conhecido:** quando uma senha comum coincide, o resumo da tarefa atualmente indica a conta ao lado da senha encontrada. Isso viola a regra acima de "nunca associar valores a identidades". Trate `assets/tier23-validation-results.json` como classificado. Antes de compartilhar, verifique se o relatório gerado está mascarado (o padrão de `reporting.credentialDisclosure` é `masked`).
- Nunca gere um pacote de evidências para o auditor com `--include-evidence` enquanto houver uma extração de hashes em `evidence/`. Destrua a extração e a saída da tarefa ao encerrar o trabalho, e registre a destruição.

**Não é o mesmo que verificações com credenciais.** O cartão **"Look inside your computers (credentialed checks)"** (rótulo `wiz.cw_title`, ajuda `cred.wizard`) inicia sessão nos hosts para ler atualizações, software e configurações. Ele não audita a força das senhas. Também é Nível 2 e exige um registro de autorização por escrito (ajuda `cred.authrecord`). Os servidores Linux usam apenas chaves SSH, e você aprova a impressão digital da identidade de cada servidor em **"Step 3 of 5: Confirm your servers' identity"** (ajuda `cred.hostkeys`). A senha de uma conta de serviço do Windows é digitada apenas no painel, usada somente naquela execução e nunca salva. **Nunca peça ao usuário que digite ou compartilhe uma senha neste chat**, e nunca coloque uma senha em uma linha de comando.

## Salvaguardas

- Nunca exfiltre o NTDS.dit nem qualquer material de credenciais. Nunca cole senhas em texto claro no chat, em qualquer sistema externo ou em algo rastreado pelo git (`activity-log.md` e `findings/` permanecem mascarados). A divulgação de valores acontece apenas dentro do relatório/anexo classificado, apenas quando a política permite, conforme os modos acima.
- O anexo `full` (associado a identidades) é o artefato de maior risco de todo o trabalho: criptografe-o, restrinja o acesso à equipe de redefinição e destrua-o após as redefinições. Nunca o transforme no relatório principal nem o envie por e-mail.
- A extração e a quebra são Nível 2: pare e aguarde aprovação explícita, use apenas o sistema offline isolado aprovado e interrompa se o escopo ou a custódia não estiverem claros.
- Destrua com segurança os hashes, a saída da quebra e os arquivos derivados ao encerrar o trabalho e registre a destruição. Registre cada ação em `activity-log.md`; escale via `engagement-orchestrator`.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `gui.card_tools` | Security Tools | Ferramentas de Segurança |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
<!-- labels:end -->
