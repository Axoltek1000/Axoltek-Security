<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi e ferramentas de rede

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

O menu 1 verifica o Wi-Fi ao seu redor e, quando o dispositivo entra na sua própria rede, vigia essa rede contra intrusos.

No modo Bluetooth, escolher qualquer opção de Wi-Fi primeiro reinicia o dispositivo no modo normal (cerca de 10 s). As ferramentas de LAN, Net diagnostics e WireGuard então esperam até 20 s para o Wi-Fi salvo se conectar.

<!-- feature: wifi-scan -->
## Varrer e inspecionar pontos de acesso

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### O que faz

Lista as redes Wi-Fi ao seu redor (três passagens, ativa e passiva, até cerca de 12 s) e avalia cada uma: aberta, WEP/WPA antigo, só WPA2, oculta ou com sinal forte vazando para fora.

<!-- section: when -->
### Quando usar

Para verificar a segurança do seu próprio Wi-Fi ou ver o que alguém de fora vê da rua.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Ele só escuta os anúncios das redes; nunca se conecta. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 1. Wi-Fi, destaque 1. Scan & Inspect APs e aperte a roda.
2. Espere a varredura terminar (até cerca de 12 s; ela termina assim que as passagens acabam).
3. Gire a roda para percorrer as redes, as de maior risco primeiro.
4. Aperte a roda ou OK para sair.

![Varrer e inspecionar pontos de acesso: o item de menu, destacado](../images/wifi-scan-menu.png)

![Varrer e inspecionar pontos de acesso: a lista de redes (nomes mascarados)](../images/wifi-scan-run.png)

<!-- section: result -->
### O que o resultado significa

Cada cartão mostra a gravidade (CRIT, HIGH, MED, LOW ou PASS), o canal e o sinal, a fraqueza (WEAK) e a correção (FIX), por exemplo "Enable WPA3-SAE/PMF". Nas capturas de tela, os nomes das redes aparecem mascarados como WiFi-01.

<!-- section: next -->
### O que fazer a seguir

Corrija primeiro a rede mais fraca no seu roteador. O comando de voz "scan network" inicia esta mesma varredura.

<!-- feature: wifi-sniff -->
## Escuta de sondagens e EAPOL

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### O que faz

Escuta o tráfego Wi-Fi por 120 segundos e conta as solicitações de sondagem (telefones procurando redes conhecidas), os handshakes EAPOL (dispositivos se conectando) e os quadros de desautenticação.

<!-- section: when -->
### Quando usar

Para ver quão "falantes" são os dispositivos ao redor, ou se alguém está derrubando dispositivos do Wi-Fi.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só recebe, mas também conta quadros dos telefones de pessoas próximas. Colete apenas o que o teste precisa. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 1. Wi-Fi, destaque 2. Probe/EAPOL Sniff e aperte a roda.
2. Acompanhe a contagem regressiva (120 s). Gire a roda para +60 s, ou aperte BACK para parar antes.
3. A linha 2 diz se ele salta pelos canais 1-13 ou fica preso a um canal (por exemplo, quando o dispositivo está conectado a um Wi-Fi).
4. Leia o cartão final e aperte a roda ou OK.

![Escuta de sondagens e EAPOL: o item de menu, destacado](../images/wifi-sniff-menu.png)

![Escuta de sondagens e EAPOL: a tela de execução enquanto trabalha](../images/wifi-sniff-run.png)

<!-- section: result -->
### O que o resultado significa

Contagem de sondagens, EAPOL, desautenticações e beacons. Zero quadros, nem mesmo beacons, significa um lugar muito silencioso ou falha na recepção Wi-Fi. Quadros de desautenticação em vermelho indicam que uma rede pode estar sob ataque.

<!-- section: next -->
### O que fazer a seguir

Se vir quadros de desautenticação na sua própria rede, ative Protected Management Frames (802.11w) no roteador.

<!-- feature: wifi-portal -->
## Teste de conscientização com portal cativo

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### O que faz

Cria um falso ponto de acesso Wi-Fi para visitantes com uma página de entrada, para testar se as pessoas entram em redes desconhecidas. Conta visualizações e aceites; nunca pede nem guarda senhas.

<!-- section: when -->
### Quando usar

Somente em um exercício planejado de conscientização da equipe, nas suas próprias instalações e com permissão.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Transmite uma rede Wi-Fi em que pessoas reais podem entrar. Use somente com consentimento e desligue logo em seguida. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 1. Wi-Fi, destaque 3. Captive Portal AP e aperte a roda. Abre-se uma lista de ajustes; nada é transmitido ainda.
2. Opcional: gire até 2. Tpl e aperte para mudar o visual da página.
3. Gire até 1. [START Captive Portal] e aperte a roda para iniciá-lo. Atenção: escolher 3. Preset, 4. CloneAP ou 5. Custom SSID também inicia o ponto de acesso com esse nome.
4. Ao terminar, escolha 1. [STOP Portal AP] e depois 6. [Back to Menu].

![Teste de conscientização com portal cativo: o item de menu, destacado](../images/wifi-portal-menu.png)

<!-- section: result -->
### O que o resultado significa

O cabeçalho mostra PORTAL ON com V (visualizações) e C (pessoas que aceitaram). Números altos indicam que a equipe precisa de treinamento.

<!-- section: next -->
### O que fazer a seguir

Pare o portal, apague as contagens que não precisar e oriente a equipe sobre os riscos de Wi-Fi desconhecido.

<!-- feature: wifi-wids -->
## Verificação WIDS de desautenticação

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### O que faz

Uma escuta de 60 segundos como a do sniff, focada em ataques de desautenticação (um detector simples de intrusão sem fio).

<!-- section: when -->
### Quando usar

Quando o Wi-Fi cai repetidamente sem motivo claro.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só recebe; o dispositivo nunca envia quadros de desautenticação. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 1. Wi-Fi, destaque 4. Deauth WIDS Check e aperte a roda.
2. Deixe rodar 60 s (gire para +30 s, BACK para parar).
3. Leia o cartão final.

![Verificação WIDS de desautenticação: o item de menu, destacado](../images/wifi-wids-menu.png)

![Verificação WIDS de desautenticação: a tela de execução enquanto trabalha](../images/wifi-wids-run.png)

<!-- section: result -->
### O que o resultado significa

"Deauth/WIDS Alerts" acima de zero (em vermelho) significa que quadros de desautenticação foram vistos por perto.

<!-- section: next -->
### O que fazer a seguir

Repita perto do ponto de acesso; se os alertas continuarem, ative 802.11w no roteador e avise quem administra a rede.

<!-- feature: wifi-tripwire -->
## Armadilha de rede (LAN tripwire)

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### O que faz

Abre portas de serviço falsas (como SSH, SMB, RDP) no próprio endereço do dispositivo na sua rede. Ninguém deveria se conectar a elas, então qualquer conexão é um alarme.

<!-- section: when -->
### Quando usar

Como sensor barato de alerta precoce na rede de casa ou do escritório.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Ele só escuta no próprio dispositivo e nunca se conecta para fora. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Primeiro conecte-se ao seu Wi-Fi: 9. Settings > 1. Connect Local WiFi.
2. Abra 1. Wi-Fi, destaque 5. LAN Tripwire e aperte a roda.
3. Aperte a roda para armar ou desarmar. Gire a roda para percorrer os alertas.
4. Aperte OK/BACK (ou segure a roda) para sair; a armadilha continua funcionando em segundo plano. No modo Bluetooth, o dispositivo primeiro reinicia no modo normal e espera o Wi-Fi salvo.

![Armadilha de rede (LAN tripwire): o item de menu, destacado](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### O que o resultado significa

Cada alerta mostra a hora, o endereço do visitante e a porta, além dos primeiros bytes enviados ("peek"). Qualquer alerta significa que algo está vasculhando sua rede.

<!-- section: next -->
### O que fazer a seguir

Encontre o aparelho com esse endereço. O serviço de alertas da GUI pode enviar esses avisos para o seu telefone.

<!-- feature: wifi-baseline -->
## Definir a referência da rede

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### O que faz

Percorre a sua rede com delicadeza (cerca de 17 pedidos por segundo, por até 45 s) e salva a lista dos dispositivos presentes agora. A varredura pode terminar antes; isso conta como concluído. A vigilância de dispositivos novos compara com ela.

<!-- section: when -->
### Quando usar

Uma vez, quando souber que todos os dispositivos da rede são seus.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Ele só pergunta "quem está aí"; nunca entra nos dispositivos nem os varre. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Conecte-se antes ao seu Wi-Fi (9. Settings > 1).
2. Abra 1. Wi-Fi, destaque 6. Set LAN Baseline e aperte a roda.
3. Aperte a roda para percorrer e salvar. Isso substitui qualquer referência anterior.
4. Espere a barra de progresso e aperte OK/BACK para sair (OK durante a varredura a cancela).

![Definir a referência da rede: o item de menu, destacado](../images/wifi-baseline-menu.png)

<!-- section: result -->
### O que o resultado significa

"Saved baseline: N devs" é o número de dispositivos registrados.

<!-- section: next -->
### O que fazer a seguir

Ative 7. New-Device Watch.

<!-- feature: wifi-watch -->
## Vigilância de dispositivos novos

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### O que faz

A cada poucos minutos (10 por padrão) percorre a rede e avisa sobre dispositivos novos, mudança no endereço do roteador (sinal de falsificação ARP), respostas DNS que parecem sequestradas e mudanças de portal cativo.

<!-- section: when -->
### Quando usar

Em casa ou num pequeno escritório onde você sabe quais dispositivos devem estar.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. A mesma varredura delicada da referência; nunca varre portas. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Defina antes uma referência (6. Set LAN Baseline).
2. Abra 1. Wi-Fi, destaque 7. New-Device Watch e aperte a roda.
3. Aperte a roda para ligar ou desligar a vigilância. Gire para percorrer os alertas.
4. Aperte OK/BACK para sair; a vigilância continua.

![Vigilância de dispositivos novos: o item de menu, destacado](../images/wifi-watch-menu.png)

<!-- section: result -->
### O que o resultado significa

"Base" e "Now" mostram quantos dispositivos eram esperados e quantos são vistos. DNS:HIJACK? ou Net:PORTAL em vermelho pedem atenção. Telefones com endereços aleatórios podem parecer novos todos os dias.

<!-- section: next -->
### O que fazer a seguir

Confira os dispositivos desconhecidos em 8. Show LAN Devices e no roteador.

<!-- feature: wifi-devices -->
## Mostrar os dispositivos da rede

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### O que faz

Lista os dispositivos encontrados na sua rede com endereço e identificador de hardware. A varredura leva até 45 s e pode terminar antes (concluída). Nas capturas de tela, endereços e identificadores de hardware aparecem mascarados.

<!-- section: when -->
### Quando usar

Para ver o que está na sua rede agora.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Lista só de leitura; apertar a roda faz a mesma varredura delicada da referência. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 1. Wi-Fi, destaque 8. Show LAN Devices e aperte a roda.
2. Gire para rolar. Aperte a roda para varrer de novo.
3. Aperte OK/BACK para sair.

![Mostrar os dispositivos da rede: o item de menu, destacado](../images/wifi-devices-menu.png)

<!-- section: result -->
### O que o resultado significa

Um * vermelho marca um dispositivo que não está na referência. Um r marca um endereço aleatório (privado), comum em telefones. O roteador aparece em verde.

<!-- section: next -->
### O que fazer a seguir

Identifique cada dispositivo com *. Se algum for desconhecido, troque a senha do Wi-Fi.

<!-- feature: wifi-diag -->
## Diagnóstico de rede

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### O que faz

Um testador de rede de bolso: detalhes do enlace Wi-Fi, IP/gateway/DNS, ping, consulta DNS, teste de uma porta TCP, latência e velocidade. Uma execução leva no máximo 50 s; a GUI continua respondendo e pode pará-la.

<!-- section: when -->
### Quando usar

Quando "a internet está lenta" ou um aparelho não alcança um servidor.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Cada teste toca um único alvo, só quando você pede. Não é um varredor de portas. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Conecte-se antes a um Wi-Fi (9. Settings > 1).
2. Abra 1. Wi-Fi, destaque 9. Net Diagnostics e aperte a roda.
3. Gire até um teste e aperte a roda para executá-lo. Use Target> e Port> para mudar o que é testado.
4. Aperte OK/BACK (ou escolha [Back]) para sair.

![Diagnóstico de rede: o item de menu, destacado](../images/wifi-diag-menu.png)

![Diagnóstico de rede: a tela de execução enquanto trabalha](../images/wifi-diag-run.png)

<!-- section: result -->
### O que o resultado significa

PING OK ou PING FAILED, DNS OK ou DNS FAILED, e os tempos. Se o ping ao gateway falha, o problema é o Wi-Fi; se o ping funciona mas o DNS falha, o problema é o DNS.

<!-- section: next -->
### O que fazer a seguir

Corrija a primeira camada que falhar (Wi-Fi, depois roteador, depois DNS, depois servidor).

<!-- feature: wifi-wireguard -->
## VPN WireGuard

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### O que faz

Conecta o dispositivo ao seu próprio servidor VPN WireGuard, para que o tráfego dele passe pela sua VPN em redes não confiáveis.

<!-- section: when -->
### Quando usar

Em Wi-Fi público, ou para alcançar a rede de casa de fora.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. As chaves só são carregadas pelo cabo USB a partir da GUI e nunca são mostradas nem devolvidas. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Carregue as configurações da VPN pela GUI via USB (aba Wireless > WireGuard VPN).
2. No dispositivo abra 1. Wi-Fi > 10. WireGuard VPN.
3. Escolha Connect VPN e aperte a roda. Status / Details mostra o estado.
4. Escolha Disconnect VPN ao terminar; OK/BACK sai.

![VPN WireGuard: o item de menu, destacado](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### O que o resultado significa

O título mostra UP quando conectado, READY quando configurado mas desligado e NO CFG quando não há configurações carregadas.

<!-- section: next -->
### O que fazer a seguir

Ative Auto-connect só se quiser a VPN sempre que o dispositivo entrar em um Wi-Fi.

<!-- feature: wifi-travel -->
## Roteador de viagem

**Onde encontrar:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### O que faz

Compartilha o Wi-Fi em que o dispositivo entrou (por exemplo, de um hotel) como seu próprio ponto de acesso protegido, para que notebook e telefone só vejam o dispositivo. Desliga após um temporizador (60 minutos por padrão).

<!-- section: when -->
### Quando usar

Em viagem, para manter seus aparelhos fora de uma rede compartilhada.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Transmite um ponto de acesso Wi-Fi. Use somente para os seus próprios aparelhos. A senha só aparece na tela do dispositivo. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Conecte-se antes ao Wi-Fi de origem (9. Settings > 1).
2. Abra 1. Wi-Fi, destaque 11. Travel Router e aperte a roda.
3. Escolha Start Hotspot. Escolha Show SSID + Password para ler os dados no dispositivo.
4. Escolha Stop Hotspot ao terminar. [Back] o deixa funcionando em segundo plano.

![Roteador de viagem: o item de menu, destacado](../images/wifi-travel-menu.png)

<!-- section: result -->
### O que o resultado significa

A linha de estado mostra quantos clientes estão conectados e quando ele desligará. Enquanto funciona, o ponto de pareamento do dispositivo fica desligado: use o cabo USB para a GUI.

<!-- section: next -->
### O que fazer a seguir

Pare o ponto de acesso ao sair. Use New Password antes de compartilhá-lo com um grupo novo.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
