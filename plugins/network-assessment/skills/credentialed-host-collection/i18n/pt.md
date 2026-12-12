<!-- translation: lang=pt source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Coleta de hosts com credenciais

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

A varredura feita de fora adivinha as versões a partir dos banners. Fazer login em um host lê o que está realmente instalado, que atualizações existem e como está configurado. Isso transforma achados "potenciais" em confirmados, descarta falsos alarmes e torna possíveis, de todo, as verificações de hardening. É também a operação mais sensível que o Axoltek faz, por isso cada etapa é controlada, somente leitura e registrada.

**Pré-requisitos:** escopo aprovado, os hosts em `engagement/scope.json`, a execução no **Nível 2**, um registro de autorização escrito que cubra todos os hosts e trabalho sob o `safety-ruleset`. Nada é alterado em um alvo: todos os comandos são somente leitura e ficam listados no log de evidências.

## Regras de ouro para a conversa

- **Nunca peça uma senha, uma chave privada ou uma frase secreta no chat** e nunca coloque nenhuma delas em uma linha de comando, em um arquivo ou em um achado. O usuário digita os dados de login do Windows apenas no assistente da GUI. Eles são usados em uma única execução e nunca são salvos.
- **O Linux usa apenas chaves.** Um agente SSH (recomendado) ou um arquivo de chave. Por concepção, não existe opção de senha para o Linux.
- **Diga ao usuário o que será lido.** O assistente lista cada sonda e cada comando. Nada fora dessa lista é executado.
- **Explique as recusas com clareza.** Se a verificação de segurança recusar (sem registro de autorização, janela expirada, host não coberto, método de login errado, identidade do servidor não confiável, sinalizador STOP), nada foi contatado. Ajude a corrigir a causa; não procure uma forma de contorná-la.

## Planejar a coleta

1. **Obtenha primeiro a permissão por escrito.** Preencha o registro de autorização: quem deu a permissão, como proprietário ou por delegação (com a referência da delegação), a referência do documento assinado, a data e a impressão digital SHA-256, as datas de início e de fim, as faixas de hosts Windows e Linux cobertas, o nome da conta de varredura (nunca a sua senha) e o método de login. Os sistemas administrados por outra parte (um provedor de TI, uma empresa de nuvem, o dispositivo pessoal de um funcionário) precisam também do consentimento dessa parte.
2. **Use uma conta dedicada com privilégio mínimo.** Uma conta de varredura somente leitura por plataforma, não uma conta pessoal nem de administrador do domínio.
3. **Windows (WinRM).** Escolha HTTPS criptografado (recomendado), Kerberos ou Negotiate. O Axoltek nunca usa Basic, WinRM sem criptografia, CredSSP nem alterações em TrustedHosts. São executadas três sondas somente leitura por host: nível de atualização, software instalado (chaves de registro de desinstalação, IDs de hotfix) e configurações de segurança (antivírus, criptografia de disco, firewall, área de trabalho remota, logs do PowerShell, administradores locais). A senha chega ao processo local do PowerShell pela entrada padrão, nunca pela sua linha de comando.
4. **Linux/Unix (SSH).** O Axoltek usa o cliente OpenSSH do sistema com exatamente uma chave: a chave do agente que você escolher ou um arquivo de chave. O assistente pode criar uma chave de varredura e fornece a linha `authorized_keys` (restrita a este computador) para o administrador do servidor. Só são executados comandos somente leitura que constam da lista de permissões.
5. **Aprove a identidade de cada servidor.** Antes de qualquer login no Linux, verifique os servidores e compare cada impressão digital da chave do host com o que o administrador vê no servidor. Apenas os servidores confiáveis são contatados. Um servidor cuja identidade mudou é interrompido imediatamente e não pode voltar a ser considerado confiável sem uma substituição explícita.
6. **As verificações de administrador são opcionais.** Algumas configurações do Linux (configurações efetivas do SSH, regras de firewall, regras de auditoria) precisam de sudo. Só são executadas quando o escopo permite sudo **e** a execução o ativa, e apenas os comandos somente leitura listados via `sudo -n`. Deixar desligado é seguro: essas configurações aparecem como "não avaliadas".

## Ler os resultados

- **Por host:** cada computador mostra como foi acessado (WinRM, SSH, SSH+sudo) e um resultado: `ok`, `auth_failed`, `hostkey_mismatch`, `timeout`, `error` ou `not_attempted`, com uma dica simples de "o que fazer".
- **O que os dados alimentam:** `vulnerability-content-and-correlation` cruza o inventário de software com os dados dos fabricantes; `patch-and-eol-review` usa o nível de atualização e o fim de vida; as regras de hardening avaliam as configurações coletadas. Os coletores não escrevem achados próprios.
- **Fatos faltantes não são aprovações.** Uma configuração que não pôde ser lida é "não avaliada", nunca "conforme". Informe a cobertura com honestidade, incluindo os hosts em que o login falhou.

## Registrar os achados

Os achados vêm dos processos de correspondência, no esquema do `risk-scoring`: `f-vuln-cred-*` (correções faltantes), `f-eol-*` (fim do suporte), `f-patch-remote-*` (idade das atualizações do Windows e atualizações pendentes) e `f-harden-*` (um por regra de hardening reprovada), cada um com `confidence: confirmed (credentialed)` ou `likely (credentialed version)`. As referências de frameworks incluem o CIS Control 4 "Secure Configuration" e o Control 7 "Continuous Vulnerability Management", as atualizações do Essential Eight, o NZISM e os frameworks escolhidos para o relatório. Pontue com `risk-scoring`; ordene o trabalho através do `engagement-orchestrator`.

## Salvaguardas

- Apenas Nível 2. O nível, o registro de autorização, a inclusão no escopo, a janela de testes, a retenção, as exclusões, o sinalizador STOP e (para SSH) as identidades de servidores confiáveis são verificados de novo antes de cada host e de cada comando. Qualquer falha para tudo antes do contato.
- Sempre somente leitura. Nenhuma instalação, alteração de serviço, reinício ou escrita em nenhum alvo.
- Os segredos ficam fora do registro: se uma saída registrada alguma vez contiver um, esse arquivo de evidência é substituído por `[redacted: secret detected]`.
- Os sistemas fora do escopo e os que nunca devem ser tocados ficam intactos. Registre a execução em `activity-log.md`.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. Em **02 · Nível de Execução & Governança** (chave de rótulo `gui.card_tier`, id de ajuda `tier`), escolha o Nível 2.
2. Abra **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`) e siga as suas cinco etapas:
   - **Etapa 1 de 5: Permissão** (`wiz.cw_s1_title`, id de ajuda `cred.permission`): marque os tipos de computadores permitidos, depois preencha **Permissão por escrito (registro de autorização)** (`wiz.cw_auth_legend`, id de ajuda `cred.authrecord`) e pressione **Salvar o registro de permissão** (`wiz.cw_auth_save`).
   - **Etapa 2 de 5: Dados de login** (`wiz.cw_s2_title`): **Computadores Windows** (`wiz.cw_2a_title`, id de ajuda `cred.windows_depth`; id de ajuda do domínio `cloud.domain`) e **Servidores Linux / Unix** (`wiz.cw_2b_title`, id de ajuda `cred.linux`). Use primeiro **Testar em um computador** (`wiz.cw_test_btn`). Por segurança, o campo da senha do Windows é esvaziado depois de um teste.
   - **Etapa 3 de 5: Confirme a identidade dos seus servidores** (`wiz.cw_s3_title`, id de ajuda `cred.hostkeys`): **Verificar servidores** (`wiz.cw_ks_btn`), compare as impressões digitais e depois **Salvar os servidores confiáveis** (`wiz.cw_pins_save`).
   - **Etapa 4 de 5: Verificações de administrador (opcional)** (`wiz.cw_s4_title`, id de ajuda `cred.sudo`).
   - **Etapa 5 de 5: Revisar e executar** (`wiz.cw_s5_title`, id de ajuda `cred.review`): verifique os dados de vulnerabilidade (id de ajuda `vulndata`) e depois pressione **Executar Avaliação de Segurança** (`gui.btn_run`, id de ajuda `run.controls`).
3. Leia **Resultados com credenciais** (`wiz.cw_res_title`, id de ajuda `cred.results`).

**CLI.** A GUI é o caminho recomendado. Uma execução pela linha de comando é `./tools/easy-run.ps1 -Tier 2`. Ela só inicia os coletores em uma execução de Nível 2 ou 3 que seja efetivamente realizada, e apenas quando as variáveis de login de uma execução descritas em `docs/CONFIGURATION.md` estão definidas. O usuário define essas variáveis no seu próprio terminal; nunca as defina, leia ou mostre pelo usuário. O Linux precisa de `AXOLTEK_SSH_USER` mais `AXOLTEK_SSH_KEY` (o caminho de um arquivo de chave) ou `AXOLTEK_SSH_AGENT=1` com `AXOLTEK_SSH_AGENT_PUB`; não existe nenhuma variável de senha para o Linux. As etapas isoladas são executadas a partir da pasta `tools`:

| Tarefa | Comando |
|---|---|
| Apenas a coleta do Linux | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Apenas a coleta do Windows (login definido pelo caminho de execução da GUI) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Avaliar as regras de hardening nas configurações coletadas (offline) | `python -m axoltek.patch.hardening_rules ../engagement` |
| Verificar apenas os arquivos de regras de hardening | `python -m axoltek.patch.hardening_rules --validate-only` |

**Onde ficam os resultados (pasta do engajamento).**

- `assets/software-inventory.json` e `assets/host-config.json` (combinados pelo endereço IP entre WinRM e SSH), e `assets/remote-patch-results.json` (Windows).
- `credentialed/ssh-host-keys.json` (identidades de servidores confiáveis), com cópias em `evidence/credentialed/pins/`.
- `evidence/credentialed/<run_id>/commands.jsonl`: cada comando executado, por host.
- `evidence/check-results.jsonl`: evidência positiva das verificações aprovadas.
- `scope.json`: o registro de autorização e as plataformas permitidas.

**Nível.** Nível 2 para qualquer login. A avaliação offline de hardening é Nível 1.

**Como verificar.** Em **Resultados com credenciais**, cada host no escopo deve mostrar `ok` ou um motivo. Abra `evidence/credentialed/<run_id>/commands.jsonl` e confirme que só foram executados comandos somente leitura listados. Verifique se nenhum arquivo do engajamento contém a senha.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `help.cred.wizard.title` | Look inside your computers | Olhar dentro dos seus computadores |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | Etapa 1 de 5: Permissão |
| `help.cred.permission.title` | Permission | Permissão |
| `wiz.cw_auth_legend` | Written permission (authorization record) | Permissão por escrito (registro de autorização) |
| `help.cred.authrecord.title` | Written permission record | Registro de permissão por escrito |
| `wiz.cw_auth_save` | Save the permission record | Salvar o registro de permissão |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | Etapa 2 de 5: Dados de login |
| `wiz.cw_2a_title` | Windows computers | Computadores Windows |
| `help.cred.windows_depth.title` | Windows sign-in | Login no Windows |
| `help.cloud.domain.title` | Windows domain login | Login no domínio Windows |
| `wiz.cw_2b_title` | Linux / Unix servers | Servidores Linux / Unix |
| `help.cred.linux.title` | Linux sign-in | Login no Linux |
| `wiz.cw_test_btn` | Test on one computer | Testar em um computador |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | Etapa 3 de 5: Confirme a identidade dos seus servidores |
| `help.cred.hostkeys.title` | Server identity | Identidade do servidor |
| `wiz.cw_ks_btn` | Check servers | Verificar servidores |
| `wiz.cw_pins_save` | Save trusted servers | Salvar os servidores confiáveis |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | Etapa 4 de 5: Verificações de administrador (opcional) |
| `help.cred.sudo.title` | Administrator checks (sudo) | Verificações de administrador (sudo) |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | Etapa 5 de 5: Revisar e executar |
| `help.cred.review.title` | Review before you run | Revise antes de executar |
| `help.vulndata.title` | Vulnerability data | Dados de vulnerabilidade |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `wiz.cw_res_title` | Credentialed results | Resultados com credenciais |
| `help.cred.results.title` | Credentialed results | Resultados com credenciais |
<!-- labels:end -->
