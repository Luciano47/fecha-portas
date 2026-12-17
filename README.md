# Fecha Portas 🛡️🪰

Verifica as portas abertas do seu próprio servidor/computador, diz quais
fechar e gera os comandos de firewall — com a **Mosca de Segurança sempre
ativa** vigiando cada anomalia. Defensivo/educacional: lê as portas em
escuta da própria máquina (`/proc/net/tcp`), não sonda terceiros e não
executa comando nenhum sozinho; quem aplica é o administrador.

## Instalação e uso

```bash
git clone https://github.com/Luciano47/fecha-portas
cd fecha-portas
python3 fecha_portas.py                 # audita as portas em escuta desta máquina
python3 fecha_portas.py 443 23 3306     # audita uma lista informada
python3 testar_100.py                   # prova 100/100
python3 testar_mosca_100.py             # prova da Mosca 100/100
```

Regra: **deny-by-default**. Só ficam abertas **443/8443** (HTTPS). Porta
perigosa conhecida fecha, e porta desconhecida também fecha — se ninguém
sabe quem abriu, pode ser porta escondida.

## Detalhamento das aberturas — como eles entram

### 1. Servidor sem atualização
A falha já é conhecida e corrigida pelo fabricante, mas o servidor continua
com a versão antiga. O invasor usa a falha pronta, sem precisar de senha.
**Fecha assim:** atualizar sistema e programas, e tirar da internet o que
não precisa estar exposto.

### 2. Porta perigosa aberta
Serviço interno exposto direto na internet: Telnet (23, senha em texto
puro), SMB (445, ransomware), RDP (3389, força bruta), bancos de dados
(3306/5432/27017/6379) e outros 20 catalogados no programa, cada um com o
risco explicado na auditoria.
**Fecha assim:** firewall negando a porta (`sudo ufw deny 23/tcp`, gerado
pelo programa) e serviço acessível só pela rede interna/VPN.

### 3. Porta escondida deixada (backdoor)
Depois de entrar uma vez, o invasor deixa uma porta desconhecida aberta
para voltar quando quiser, mesmo se a senha trocar.
**Fecha assim:** o Fecha Portas marca toda porta desconhecida para fechar;
depois, investigar qual processo a abriu e reinstalar o que estiver
comprometido — só fechar a porta sem investigar não basta.

### 4. Senha roubada ou fraca
Vazamento, phishing ou força bruta em SSH/RDP/painel. Com a senha certa, o
invasor entra pela porta "legítima".
**Fecha assim:** senha forte e única, chave no SSH, autenticação em dois
fatores e limitar quem pode tentar entrar (IP liberado).

### 5. Programa/instalador adulterado
O programa oficial é trocado por uma versão com malware (como no alerta do
Mailbird) e a própria vítima instala a abertura.
**Fecha assim:** conferir a origem e o hash oficial antes de instalar —
é o trabalho do programa irmão, o Escudo Instalador.

## Limite honesto

Este programa audita e indica o fechamento; ele não fecha porta de servidor
de terceiros, não substitui atualização, firewall bem configurado nem
investigação de uma invasão já acontecida.

## Aberto para estudantes e universidades 🎓

Estudantes e universidades são bem-vindos: usem, estudem, melhorem e
compartilhem. Licença **MIT** — Copyright (c) 2026 Luciano Alves Bucci.
