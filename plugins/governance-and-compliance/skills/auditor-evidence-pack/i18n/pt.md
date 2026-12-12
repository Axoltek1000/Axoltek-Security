<!-- translation: lang=pt source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Pacote de evidências para o auditor

> Tradução para português de `SKILL.md` (skill `auditor-evidence-pack`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

O pacote reúne em um único arquivo zip tudo o que um auditor costuma pedir, com uma impressão digital (SHA-256) de cada arquivo, para que qualquer alteração posterior possa ser detectada. Ele **revela adulterações** (tamper-evident); não é "à prova de adulteração", "forensicamente íntegro" nem "admissível em juízo". Nunca use essas expressões.

O pacote ajuda um auditor a planejar o seu próprio trabalho. **Não** é um parecer de auditoria, uma certificação, um atestado, um relatório SOC 2, uma varredura ASV, uma avaliação de QSA nem uma Declaração de Aplicabilidade (Statement of Applicability). Diga isso claramente ao usuário antes que ele o envie.

## Antes de gerar o pacote

1. **Primeiro o relatório.** O pacote usa `report/report-model.json`. Se ele não existir, o pacote gera o modelo por conta própria, mas gerar primeiro o relatório (consulte a skill `compliance-framework-mapping`) permite que o usuário revise os achados antes que qualquer coisa saia do seu computador.
2. **Frameworks.** A matriz e as fichas de preparação cobrem os frameworks escolhidos para o relatório. Se nenhum tiver sido escolhido, o pacote usa o perfil da organização ou, na falta dele, ISO 27001 + SOC 2 + PCI DSS + NIST CSF.
3. **Dados pessoais.** Pergunte se o auditor realmente precisa dos arquivos de evidência. As evidências podem conter nomes, endereços e nomes de contas. Por padrão, elas ficam de fora; o pacote continua listando as impressões digitais delas. Inclua-as apenas quando o auditor precisar delas e o usuário tiver permissão para compartilhá-las.
4. **Assinatura (opcional).** A assinatura prova qual chave de operador produziu o pacote. Ela exige a chave Ed25519 do operador. A frase-senha é digitada pelo usuário na GUI ou passada à linha de comando pela variável de ambiente `AXOLTEK_KEY_PASSPHRASE` ou por `--passphrase-stdin`. Nunca peça ao usuário que digite uma frase-senha ou senha no chat, e nunca a coloque em uma linha de comando.

## O que há dentro

| Entrada | O que é |
|---|---|
| `README.html` / `README.md` | O que o pacote é e o que não é; aviso de idioma ("English is the reference version") |
| `00-pack-manifest.json` | Cada arquivo com o seu SHA-256 e tamanho, as versões do catálogo e do mapa, as datas dos feeds, o idioma, o modo de mascaramento, `pack_sha256` |
| `00-pack-manifest.json.sig` | Apenas quando assinado: assinatura Ed25519 do manifesto |
| `01-scope-and-authorization/` | Resumo do registro de permissão, resumo do escopo, janela de testes e níveis |
| `02-methodology.html` / `.md` | Como as verificações foram feitas, os feeds e as suas datas, declaração de uso de IA |
| `03-limitations.md` | O que uma varredura não consegue avaliar, lacunas de cobertura, ressalvas sobre ASV / QSA / CPA |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | Controle, situação, base (direta ou herdada), verificações, achados, impressão digital da evidência e resultado da verificação |
| `05-readiness/<framework>.csv` / `.html` | Ficha de preparação no estilo de uma Declaração de Aplicabilidade, com colunas em branco que a própria organização preenche |
| `06-findings.csv`, `06-unmapped-findings.csv` | Os achados e os achados sem associação a um controle |
| `07-evidence-verification.json` | Novo cálculo do hash de cada arquivo de evidência (VERIFIED, MISSING, TAMPERED ou REJECTED) e o percurso da cadeia de hashes |
| `08-chain-of-custody.md` / `.json` | Quem gerou o pacote e quando, mais um registro de transferências em branco |
| `09-attributions-and-notices.md` | Atribuições dos frameworks e das fontes de dados, aviso Apache-2.0 |
| `report-model.json` | Os dados do relatório, mascarados |
| `evidence/` | Apenas quando os arquivos de evidência foram incluídos |

As identidades são mascaradas, a menos que `reporting.credentialDisclosure` do trabalho seja `full`. No modo mascarado, o manifesto bruto de evidências fica de fora e, em seu lugar, são incluídos uma cópia mascarada e o resultado da verificação da cadeia; o README informa isso.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS), escolha o trabalho e vá até o cartão **04 · Entregáveis & Central Executiva** (chave de rótulo `gui.card_deliverables`, id de ajuda `deliverables`). Em **Pacote de evidências para auditor** (`wiz.pack_title`, id de ajuda `auditorpack`):

1. Escolha o **Idioma do pacote** (`wiz.pack_lang`). Os IDs dos controles e as linhas de atribuição permanecem em inglês.
2. Marque **Incluir os arquivos de evidência** (`wiz.pack_evidence`) apenas se o auditor precisar deles. Ao marcar, aparece um aviso sobre dados pessoais.
3. Opcionalmente, marque **Assinar o pacote com a minha chave de operador** (`wiz.pack_sign`) e digite a frase-senha da chave na caixa, se a chave tiver uma.
4. Clique em **Gerar pacote de evidências para auditor** (`wiz.pack_build`) e depois em **Baixar o pacote** (`wiz.pack_download`).

**CLI.** Execute a partir da pasta `tools/` (a raiz de importação do Python) ou defina `PYTHONPATH=tools` a partir da raiz do repositório.

| Tarefa | Comando |
|---|---|
| Gerar o pacote | `python -m axoltek.report.cli auditor-pack <engagement>` |
| Escolher os frameworks e o idioma | acrescente `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` |
| Gravá-lo também descompactado | acrescente `--dir <engagement>/report/auditor-pack-review` (pasta nova ou vazia) |
| Incluir os arquivos de evidência | acrescente `--include-evidence` (veja o aviso sobre dados pessoais acima) |
| Incluir o documento de permissão assinado | acrescente `--include-authorization-doc` |
| Assiná-lo | acrescente `--sign --signing-key <operator key PEM>`; frase-senha a partir de `AXOLTEK_KEY_PASSPHRASE` ou de `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` aceita as mesmas opções.

**Onde ficam os resultados.** Por padrão, `<engagement>/report/auditor-evidence-pack.zip` (a GUI o nomeia `auditor-pack-<UTC time>.zip`). Dentro do trabalho, um zip só pode ficar em `report/`, e nunca em `evidence/`. O comando mostra o `pack_sha256` do pacote.

**Nível.** Nível 1. A geração lê arquivos locais do trabalho e grava apenas o pacote. Nunca acessa a rede nem um alvo.

## Verificar um pacote (antes de enviar e do lado do auditor)

Ainda não há um comando separado; use o auxiliar Python (a partir de `tools/`):

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

Para verificar também quem assinou, passe o arquivo da chave pública do operador como segundo argumento:

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

Leia o resultado em palavras simples:

- `ok: true` e `pack_sha256_ok: true`: cada arquivo listado confere, nada foi acrescentado nem removido e as declarações do manifesto não mudaram.
- `mismatched`, `missing` ou `unlisted` não vazios: o pacote foi alterado depois de gerado. Não confie nele; gere-o de novo.
- `signature: valid` com `key_trusted: true`: assinado pela chave que você forneceu.
- `signature: valid-embedded-key-unverified`: o manifesto confere com a chave que está dentro do arquivo de assinatura. Isso prova a integridade, **não** quem assinou. Compare o `key_fingerprint` com o operador por um canal separado (telefone, pessoalmente).
- `signature: absent`: o pacote foi gerado sem assinatura (o padrão). Não há problema; a integridade depende do `pack_sha256` que você envia ao auditor por um canal separado.
- `signature: missing` ou `invalid`: trate o pacote como não confiável.

## Entrega

1. Entregue ao auditor o zip e, por um **canal diferente**, o seu `pack_sha256` (e a impressão digital da chave do operador, se estiver assinado).
2. Registre a entrega (liberado por, recebido por, data, meio, SHA-256 do pacote) usando como modelo o registro de transferências em branco de `08-chain-of-custody.md`. Mantenha esse registro **fora** do pacote: editar qualquer arquivo dentro do pacote altera as suas impressões digitais, e o pacote deixa de passar na verificação.
3. O zip **não é criptografado**. Se ele sair da organização, criptografe-o (por exemplo, um arquivo 7-Zip AES-256 ou o portal seguro do auditor) e envie a senha do arquivo por um canal separado.
4. Lembre ao auditor que as colunas de aplicabilidade, justificativa e status de implementação das fichas de preparação devem ser preenchidas pela organização.

## Regras

- Use apenas "revela adulterações" (tamper-evident). Nunca afirme certificação, conformidade ou um parecer.
- Os arquivos de evidência ficam de fora, a menos que o usuário confirme que o auditor precisa deles.
- Nunca peça nem manipule uma frase-senha ou senha no chat.
- Os pacotes traduzidos automaticamente dizem que o inglês é a versão de referência; mantenha esse aviso ao resumir.
- Para o significado das situações na matriz, use a skill `compliance-framework-mapping`.

Mais detalhes: [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) (seção 5) e [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (seção 6.4).

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
| `wiz.pack_lang` | Language of the pack | Idioma do pacote |
| `wiz.pack_evidence` | Include the evidence files | Incluir os arquivos de evidência |
| `wiz.pack_sign` | Sign the pack with my operator key | Assinar o pacote com a minha chave de operador |
| `wiz.pack_build` | Build auditor evidence pack | Gerar pacote de evidências para auditor |
| `wiz.pack_download` | Download the pack | Baixar o pacote |
<!-- labels:end -->
