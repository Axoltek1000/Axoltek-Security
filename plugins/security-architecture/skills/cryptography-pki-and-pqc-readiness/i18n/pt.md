<!-- translation: lang=pt source=plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md source-sha256=d506f9386a84 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Agilidade criptográfica, PKI interna e preparação pós-quântica (PQC)

> Tradução para português de `SKILL.md` (skill `cryptography-pki-and-pqc-readiness`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Os adversários praticam ativamente a coleta **Harvest-Now, Decrypt-Later (HNDL)** ("colher agora, decifrar depois") contra propriedade intelectual de longa duração, segredos de Estado, registros financeiros e dados de saúde, enquanto atacantes internos exploram com frequência modelos mal configurados do Active Directory Certificate Services (ADCS) para passar de usuário do domínio a Domain Admin em segundos.

**Pré-requisitos:** `scope-and-authorization` aprovado e trabalho sob `safety-ruleset`.

## Nível 1 — Auditoria autônoma, somente leitura, de criptografia e PKI
1. **Higiene da camada de transporte e das cifras (TLS / SSH / SMB):**
   - Audite endpoints externos e internos em busca de protocolos obsoletos: SSLv2/v3, TLS 1.0, TLS 1.1, SSHv1 e SMB/HTTP/Telnet/FTP sem criptografia.
   - Sinalize conjuntos de cifras fracos (RC4, 3DES, NULL, EXPORT, cifras em modo CBC sem EtM, troca de chaves RSA sem sigilo direto) e grupos DH fracos (< 2048 bits).
   - Verifique a validade dos certificados, o tamanho das chaves (sinalize RSA < 2048 bits ou ECC < P-256), hashes de assinatura fracos (MD5, SHA-1) e certificados curinga/autoassinados em serviços de produção.
2. **Higiene do Active Directory Certificate Services (ADCS) e da PKI interna:**
   - Faça uma inspeção LDAP somente leitura dos modelos de certificado em `CN=Configuration,DC=...` (`pKIExtendedKeyUsage`, `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`) para identificar as exposições clássicas **ESC1–ESC8**:
     - **ESC1:** modelo de Client Authentication que permite a usuários com poucos privilégios indicar um `SubjectAltName` arbitrário (`ENROLLEE_SUPPLIES_SUBJECT`), possibilitando a personificação imediata de um Domain Admin.
     - **ESC2 / ESC3:** modelos com EKU Any Purpose ou de Certificate Request Agent abertos a usuários comuns.
     - **ESC4:** ACLs permissivas (`WriteOwner`, `WriteDacl`, `WriteProperty`) em objetos de modelos de certificado.
     - **ESC8:** Web Enrollment em HTTP sem criptografia (`/certsrv/`) vulnerável a NTLM relay (`MITRE T1557.001`).
3. **Inventário e preparação para a criptografia pós-quântica (PQC) (CBOM):**
   - Monte um Cryptographic Bill of Materials (CBOM) que identifique os sistemas dependentes de algoritmos assimétricos vulneráveis à computação quântica (RSA, ECDH, ECDSA, Ed25519) para proteger dados cujo prazo de confidencialidade seja > 5 anos.
   - Verifique se gateways web externos, CDNs, VPNs e pilhas TLS modernas suportam troca de chaves híbrida pós-quântica (por exemplo, `X25519MLKEM768` / `X25519Kyber768` conforme o NIST FIPS 203).

## Nível 2 — Validação aprofundada de cifras e modelos, aprovada pelo operador
Exige aprovação explícita do operador em `approvals.json`:
1. **Enumeração completa dos handshakes TLS/SSH (`testssl.sh` / `nmap --script ssl-enum-ciphers`):**
   - Execute uma enumeração controlada de cifras contra os gateways e balanceadores de carga de aplicações dentro do escopo, para verificar a ordem estrita de cifras TLS 1.2/1.3 e a aplicação do HSTS.

## Nível 3 — Verificação final, muito restrita, do reforço e da telemetria da PKI
Exige a dupla aprovação formal Admin + CISO, aviso ao SOC e uma janela de mudança:
1. **Verificação da detecção de anomalias no registro (enrollment) do ADCS e nos certificados:**
   - Solicite um certificado de teste inofensivo, sem SANs privilegiados, e verifique se o SIEM gera alertas nos IDs de evento do Windows `4886` / `4887` (o Certificate Services recebeu/aprovou a solicitação e emitiu o certificado) quando há SANs ou EKUs anômalos.

## Referências de frameworks
- **Padrões de criptografia pós-quântica do NIST:** FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), NIST SP 800-52r2, CNSA 2.0
- **NZISM:** Capítulo 17 (criptografia: algoritmos aprovados, TLS e gestão de certificados)
- **CIS Controls v8 e ISO 27001:** CIS 3.10 (dados sensíveis só trafegam criptografados), ISO/IEC 27001:2022 A.8.24 (emprego regrado e documentado da criptografia)
- **MITRE ATT&CK:** `T1649` (roubo ou falsificação de certificados de autenticação), `T1557` (Adversary-in-the-Middle)

## Execute com o Axoltek

Aqui, a automação é parcial. Deixe claro para o usuário o que foi realmente medido.

| Verificação | O que o Axoltek faz hoje |
|---|---|
| TLS 1.0/1.1 legados e criptografia do SMB | Lidos das configurações do Windows do **próprio computador da avaliação** (Nível 1). Um host fora do escopo é informado como lacuna de cobertura, não como achado do cliente. |
| Varredura de TLS/cifras dos endpoints no escopo | Não é executada automaticamente. Se a equipe executar o testssl.sh pelo wrapper protegido `tools/runner/Invoke-SafeScan.ps1` e salvar o JSON como `<eng>/evidence/*testssl*.json`, a etapa de achados o importa (gravidade Baixa ou superior, no máximo 40 por arquivo). |
| Configurações de hosts remotos (SMBv1, assinatura SMB, NTLMv1/LM, WDigest, login SSH por senha e como root, serviços de acesso remoto em texto claro) | Cobertas pelas regras de reforço com credenciais; consulte `host-hardening-benchmark` e `credentialed-host-collection`. |
| Revisão de modelos ADCS ESC1-ESC8 | Não é medida. O relatório a lista como "Não avaliado". Faça-a manualmente com LDAP somente leitura, como descrito acima. |
| Troca de chaves híbrida pós-quântica (ML-KEM) | Não é medida. O relatório a lista como "Não avaliado". |
| Tarefa de Nível 2 `T2-CRYPTO-CIPHERS-01` | Relê o arquivo de postura criptográfica coletado e registra um veredito. Apesar do título, **não** enumera cifras por conta própria. |
| Tarefa de Nível 3 `T3-CRYPTO-CANARY-01` | Registra "Não executado": não há canário automatizado. O operador faz o registro (enrollment) aprovado e anota o resultado do SIEM. |

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. Uma execução normal de Nível 1 coleta a postura criptográfica local. Clique em **Executar Avaliação de Segurança** (`gui.btn_run`, id de ajuda `run.controls`).
2. Para a tarefa de Nível 2: em **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier`), escolha o Nível 2 e marque `T2-CRYPTO-CIPHERS-01` em **Tarefas de Nível 2 que você aprova** (`gui.legend_t2`, id de ajuda `tier.tasks`).
3. Abra os achados em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`). Os achados de criptografia usam a frente de trabalho `crypto`; os itens "Não avaliado" aparecem na lista de lacunas de cobertura.

**CLI.** Execute a partir da raiz do repositório. Antes dos comandos `python -m axoltek...`, defina `$env:PYTHONPATH='tools'` no PowerShell ou `PYTHONPATH=tools` no bash.

| Tarefa | Comando |
|---|---|
| Execução de Nível 1 (inclui o módulo de postura criptográfica) | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| Nível 2 com a tarefa de criptografia aprovada | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| Gerar o relatório de novo | `python -m axoltek.report.cli render <eng>` |

**Onde ficam os resultados.** `<eng>/assets/crypto-pqc-posture.json` (valores medidos; `null` significa não avaliado). Registros das tarefas de Nível 2 e 3: `<eng>/assets/tier23-validation-results.json`. Achados: `<eng>/findings/`. Relatório: `<eng>/report/`.

**Nível.** A leitura da postura local é Nível 1. A varredura ativa de cifras de outros sistemas e a tarefa de criptografia são Nível 2. O canário de registro (enrollment) do ADCS é Nível 3 e manual.

**Como verificar.** Abra `crypto-pqc-posture.json` e confira cada valor: `true`/`false` foi medido, `null` não foi. Confirme que cada `null` aparece como "Não avaliado" no relatório e nunca como aprovado. Nunca descreva a preparação PQC ou a higiene do ADCS como verificadas, a menos que a equipe as tenha feito manualmente e registrado a evidência.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprovação de tarefas de Nível 2 / Nível 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
<!-- labels:end -->
