<!-- translation: lang=pt source=plugins/network-assessment/skills/wifi-assessment/SKILL.md source-sha256=6eb95f26e225 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Avaliação de Wi-Fi

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

A rede sem fio estende a rede para além das paredes do edifício e costuma ser a parte menos governada do ambiente. Um SSID fraco, uma rede de convidados plana ou um ponto de acesso não autorizado podem dar a um atacante no estacionamento o mesmo alcance de alguém sentado a uma mesa. Esta skill verifica tanto a postura de segurança quanto se a cobertura é realmente adequada.

**Pré-requisitos:** escopo aprovado, SSIDs, locais e bandas de frequência no escopo listados em `engagement/scope.md` e trabalho sob o `safety-ruleset` (o levantamento passivo e a revisão de configuração são Nível 1; qualquer ataque de RF ativo é Nível 2).

## Levantamento do local — cobertura e RF

- **Mapeie o sinal e a cobertura.** Percorra os locais e registre a intensidade do sinal, as zonas sem cobertura e a propagação excessiva para além do edifício. As lacunas são um problema de disponibilidade e de segurança física; o vazamento é um problema de exposição.
- **Anote a saúde da RF.** A sobreposição de canais, as interferências e a disputa no mesmo canal afetam tanto a fiabilidade quanto a viabilidade dos ataques.

## Revisão da criptografia e da autenticação

- **Padrão de criptografia.** WPA3 é o preferível; WPA2 é aceitável com ressalvas; WEP/WPA ou SSIDs corporativos abertos são, por si só, achados. Sinalize os modos de transição que recuam silenciosamente para a opção mais fraca.
- **Modelo de autenticação.** 802.1X/EAP com identidade por usuário é melhor do que uma PSK compartilhada; uma PSK compartilhada que nunca é trocada e é conhecida em toda a organização é uma fraqueza sistêmica. Verifique o método EAP e a validação de certificados onde se usa 802.1X.
- **Proteção de quadros de gerenciamento (802.11w).** Verifique se está ativada — a sua ausência torna muito mais fácil a exposição a desautenticação e a evil twin.

## AP não autorizado, evil twin e separação

- **Exposição a APs não autorizados e a evil twins.** Detecte APs não autorizados ligados à rede corporativa e SSIDs que se fazem passar pela rede corporativa. Avalie se o WIDS/WIPS realmente os detectaria e alertaria.
- **Separação de SSIDs.** Convidados, corporativo, OT e IoT precisam ser redes isoladas, não apenas SSIDs diferentes que compartilham uma VLAN. Verifique o isolamento dos convidados (bloqueio entre clientes, sem rota para a rede interna) e se a OT/IoT não consegue chegar à rede corporativa.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (local/SSID, mascarado conforme o escopo exigir), evidência (leituras do levantamento, exportação da configuração, resultados de detecção), impacto no negócio, correção (passar para WPA3/802.1X, ativar o 802.11w, isolar os SSIDs, ajustar o WIPS) e referências de frameworks (corresponde à parte sem fio do NZISM, ao CIS Control 12 "Network Infrastructure Management" e a controles próximos do Essential Eight). Passe as falhas de separação para `internal-network-pentest`; pontue com `risk-scoring`; ordene o trabalho através do `engagement-orchestrator`.

## Salvaguardas

- Desautenticação, captura de handshakes e simulação de evil twin/AP não autorizado são Nível 2 — perturbam usuários reais e exigem aprovação explícita, um tempo limitado e cuidado para não afetar vizinhos nem SSIDs fora do escopo.
- Legislação de rádio: faça testes de desautenticação ou de evil twin apenas em um ambiente blindado ou isolado, ou onde nenhuma estação de terceiros possa ser afetada, e confirme primeiro as regras de rádio locais (Nova Zelândia: Radiocommunications Act 1989 e as General User Radio Licences; consulte `docs/LEGAL.md`). Prefira verificações passivas (por exemplo, verificar se os Protected Management Frames são obrigatórios) ao envio de quadros de desautenticação.
- Qualquer material capturado (por exemplo um handshake de PSK) só é tratado em condições autorizadas, offline e dentro do escopo; a quebra é feita em sistemas isolados aprovados e o material é destruído depois do engajamento. Nunca vise redes fora do escopo.
- Nada de bloqueio de sinal (jamming) nem de negação de serviço em nenhum nível. Registre cada ação de RF ativa em `activity-log.md`, com hora, local e SSID.

## Execute com o Axoltek

Sem um dispositivo Axoltek, esta skill é **apenas metodologia, sem automação integrada**: faça o levantamento e a revisão de configuração manualmente e escreva os achados no esquema do `risk-scoring`.

Com um dispositivo Axoltek emparelhado a este computador, a aba da GUI **02 · Segurança sem fios e física (dispositivo Axoltek, domínio 13)** (chave de rótulo `gui.tab_wireless`) ajuda nas partes passivas:

1. **Dispositivo Axoltek · emparelhamento e modo autónomo** (`gui.rf_card_device`, id de ajuda `rf.device`): emparelhe o dispositivo e verifique se está conectado.
2. **Que tipo de local você está verificando?** (`gui.facility_q`, id de ajuda `rf.guided`) e o **CHECKLIST DE RONDA EM CAMPO NO DISPOSITIVO** (`gui.rf_fieldwalk_hdr`, id de ajuda `rf.fieldwalk`) orientam a ronda pelo local.
3. **Análise de capturas e achados** (`dev29.an_title`, id de ajuda `rf.analyses`) apenas recebe. Transforma o que o dispositivo captou em achados que você revisa antes de serem salvos.

A configuração do dispositivo, as regras de rádio e tudo o que transmite estão cobertos pela skill `axoltek-device-and-rf-assessment`; leia-a antes de qualquer etapa de RF ativa.

**CLI.** Não há coletor sem fio na linha de comando. Use a GUI.

**Onde ficam os resultados (pasta do engajamento).** Os achados de rede sem fio são escritos como `findings/DOM13-*.md` e aparecem na seção sem fio e física do relatório. A pontuação da rede sem fio mostra "Not evaluated" até que uma verificação real tenha sido executada: nunca apresente isso como aprovado.

**Nível.** O levantamento passivo, a escuta e a revisão de configuração são Nível 1. Os testes de desautenticação, de captura de handshakes e de evil twin são Nível 2, exigem um ambiente blindado ou isolado e devem seguir a nota sobre legislação de rádio acima e o `docs/LEGAL.md`. Nunca peça ao usuário para digitar no chat uma senha de Wi-Fi ou qualquer outra senha.

**Como verificar.** Abra os achados `DOM13-*` e verifique se cada um indica o local ou o SSID (mascarado conforme o escopo exigir) e a evidência. Confirme que `activity-log.md` lista cada ação de RF ativa, com hora, local e SSID.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.tab_wireless` | 02 · Wireless & physical security (Axoltek device, domain 13) | 02 · Segurança sem fio e física (dispositivo Axoltek, domínio 13) |
| `gui.rf_card_device` | Axoltek device · pairing & standalone mode | Dispositivo Axoltek · emparelhamento e modo autónomo |
| `help.rf.device.title` | Axoltek handheld device | Dispositivo portátil Axoltek |
| `gui.facility_q` | What kind of place are you checking? | Que tipo de local você está verificando? |
| `help.rf.guided.title` | Guided walkthrough | Roteiro guiado |
| `gui.rf_fieldwalk_hdr` | ON-DEVICE FIELD WALK CHECKLIST (5 CHECKPOINTS) | CHECKLIST DE RONDA EM CAMPO NO DISPOSITIVO (5 PONTOS DE VERIFICAÇÃO) |
| `help.rf.fieldwalk.title` | Walk-around checklist | Checklist da ronda |
| `dev29.an_title` | Capture analysis and findings | Análise de capturas e achados |
| `help.rf.analyses.title` | Capture analysis and findings | Análise de capturas e achados |
<!-- labels:end -->
