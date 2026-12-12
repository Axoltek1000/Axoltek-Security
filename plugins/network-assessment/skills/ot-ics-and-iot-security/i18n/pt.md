<!-- translation: lang=pt source=plugins/network-assessment/skills/ot-ics-and-iot-security/SKILL.md source-sha256=5c7088d05e6f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Postura de segurança de OT / ICS, edifícios inteligentes e IoT

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

A tecnologia operacional (OT), os sistemas de gestão de edifícios (climatização, controle de acesso por crachá, CFTV, UPS, elevadores) e os sistemas de controle industrial (PLCs, RTUs, HMIs) convergem cada vez mais com as redes de TI corporativas. No entanto, os protocolos de OT legados (Modbus, BACnet, DNP3, S7comm, EtherNet/IP) não têm autenticação nativa, e as pilhas TCP/IP embarcadas, frágeis, podem travar ou provocar falhas em máquinas físicas se forem submetidas a varreduras agressivas de portas ou de vulnerabilidades.

**Pré-requisitos:** `scope-and-authorization` aprovado e trabalho sob o `safety-ruleset`. **REGRA DE SEGURANÇA CRÍTICA:** a varredura ativa de versões (`nmap -sV`, `-O`, `--script vuln`) é **estritamente proibida** contra sub-redes OT/ICS/SCADA, a menos que esteja explicitamente no escopo e aprovada sob controle de mudanças de Nível 3, durante uma parada programada da instalação.

## Nível 1 — Revisão passiva e não intrusiva da arquitetura / segmentação
1. **Auditoria da fronteira TI / OT e da segmentação segundo o modelo Purdue:**
   - Revise as regras de firewall, as ACLs dos roteadores e as tabelas de VLAN entre a TI corporativa (níveis Purdue 4/5), a DMZ industrial (nível 3.5), o controle supervisório (nível 3) e os dispositivos de controle/campo (níveis 0–2).
   - Verifique se **não existe conectividade direta de entrada ou de saída com a internet** a partir das sub-redes OT/BMS, e se todos os fluxos de telemetria de TI para OT passam por um diodo de dados, jump host ou broker protegido na DMZ industrial.
2. **Descoberta passiva e detecção de vazamento para a LAN corporativa:**
   - A partir da rede de TI corporativa (sem sondar diretamente as sub-redes OT), verifique as caches ARP, as concessões DHCP, os anúncios mDNS/SSDP e as tabelas MAC dos switches (consulta do fabricante pelo OUI) para detectar dispositivos OT/IoT ligados por engano a VLANs corporativas/de usuários comuns.
   - Identifique portas industriais/de gestão de edifícios expostas e acessíveis a partir das estações de trabalho de TI corporativas: Modbus TCP (`:502`), Siemens S7comm (`:102`), BACnet/IP (`:47808` UDP), EtherNet/IP (`:44818`), DNP3 (`:20000`), OPC UA (`:4840`), MQTT (`:1883/:8883`), câmeras RTSP (`:554`) e SNMPv1/v2c (`:161`).
3. **Acesso remoto de fornecedores e estações de engenharia:**
   - Audite como os fornecedores terceiros de climatização, elevadores ou produção se conectam (sinalize contas compartilhadas de TeamViewer/AnyDesk/VPN sem monitoramento; exija MFA resistente a phishing + gravação de sessões just-in-time através de um bastion PAM).

## Nível 2 — Verificação da fronteira aprovada pelo operador
Requer aprovação explícita do operador em `approvals.json`:
1. **Verificação das ACLs de firewall entre zonas (da TI em direção ao firewall de fronteira da OT):**
   - Verifique, a partir de uma estação de trabalho corporativa comum, se o firewall de fronteira da OT descarta tentativas de conexão TCP não autorizadas às portas de controle industrial (`:102`, `:502`, `:44818`, `:47808`).

## Nível 3 — Verificação, muito restrita, da telemetria de OT durante uma janela de parada
Requer a assinatura de Admin + CISO + responsável pela instalação/infraestrutura, aviso ao SOC e uma janela de manutenção programada:
1. **Verificação do NDR de OT e da detecção de anomalias de protocolo:**
   - Reproduza um pcap seguro ou execute uma consulta de estado somente leitura ao HMI aprovada pelo fornecedor para confirmar que o Network Detection & Response de OT (Nozomi, Claroty, Dragos, Defender for IoT) alerta o SOC.

## Referências de frameworks
- **ISA/IEC 62443:** zonas e condutos, requisitos fundamentais (FR 1–7), níveis de segurança (SL 1–4)
- **NIST SP 800-82 Rev. 3:** Guide to Operational Technology (OT) Security e arquitetura de referência Purdue
- **MITRE ATT&CK for ICS:** `T0886` (Remote Services), `T0855` (Unauthorized Command Message), `T0866` (Exploitation of Remote Services)
- **CIS Controls v8 e NZISM:** Control 1 (inventário de ativos da empresa), Control 12 (gestão da infraestrutura de rede), Control 13 (monitoramento de rede)


## Execute com o Axoltek

**Apenas metodologia, sem automação integrada** para as verificações de protocolos de OT. O Axoltek não tem sondas para Modbus, BACnet, S7comm, DNP3 nem EtherNet/IP, e não deve ser apontado para sub-redes OT com varredura ativa de versões (veja a regra de segurança acima).

Em que o Axoltek ajuda:

- **Manter a OT fora da varredura.** Coloque as sub-redes OT/ICS/BMS em `outOfScope` no `engagement/scope.json` através de **01 · Escopo & Engajamento** (chave de rótulo `gui.card_scope`, id de ajuda `scope`). O que está fora do escopo prevalece sempre, por isso o guard recusa qualquer comando que as toque.
- **Detecção de vazamento a partir do lado da TI.** Uma execução normal de Nível 1 (**Executar Avaliação de Segurança**, `gui.btn_run`, id de ajuda `run.controls`) nas faixas corporativas registra em `assets/inventory.json` qualquer porta industrial ou de gestão de edifícios exposta. Revise esse arquivo em busca de `502`, `102`, `47808`, `44818`, `20000`, `4840`, `1883`/`8883`, `554` e `161`. O Axoltek não gera um achado de OT próprio para elas: escreva o achado manualmente.
- **Nunca tocar automaticamente.** Os planejadores de correção e de anéis de atualização classificam os ativos de OT como "nunca tocar automaticamente": qualquer alteração neles exige uma aprovação de Nível 3.

**CLI.** `./tools/easy-run.ps1 -Tier 1` apenas nas faixas de TI. Não use `Invoke-SafeScan.ps1` contra endereços de OT.

**Onde ficam os resultados.** `assets/inventory.json`, `evidence/`, `activity-log.md`; os achados que você escrever manualmente vão para `findings/`.

**Nível.** A revisão passiva é Nível 1, a verificação da fronteira é Nível 2 e qualquer verificação da telemetria de OT é Nível 3, com as assinaturas listadas acima.

**Como verificar.** Confirme que as faixas de OT aparecem em `outOfScope` no `scope.json` e que `activity-log.md` não mostra nenhum comando contra elas.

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
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
<!-- labels:end -->
