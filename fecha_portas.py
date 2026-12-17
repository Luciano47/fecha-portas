"""Fecha Portas 🛡️🪰 — verifica portas abertas e indica o fechamento.

Defensivo/educacional, para o seu próprio servidor/computador:
- lê as portas em escuta no próprio Linux (/proc/net/tcp e tcp6), sem sondar terceiros;
- classifica cada porta: liberada (443/8443), perigosa conhecida ou desconhecida;
- a Mosca de Segurança vigia sempre: porta perigosa aberta = anomalia registrada;
- gera os comandos de firewall (ufw/iptables) para fechar, mas NÃO executa nada
  sozinho — quem aplica é o administrador, depois de conferir a lista.

Uso:
    python3 fecha_portas.py            # audita as portas em escuta desta máquina
    python3 fecha_portas.py 443 23 3306 8443   # audita uma lista informada
"""
import sys

try:
    from mosca_seguranca import MoscaSeguranca
except ImportError:  # pragma: no cover
    MoscaSeguranca = None

LIBERADAS = {443: "HTTPS", 8443: "HTTPS alternativo"}

# porta -> (serviço, como o invasor entra por ela)
PERIGOSAS = {
    21: ("FTP", "senha em texto puro e arquivos sem criptografia"),
    22: ("SSH exposto", "força bruta de senha; só com chave e IP liberado"),
    23: ("Telnet", "tudo em texto puro, inclusive a senha"),
    25: ("SMTP aberto", "vira relay de spam e porta de entrada"),
    53: ("DNS aberto", "amplificação de ataque e envenenamento de respostas"),
    80: ("HTTP sem TLS", "dados e senha sem criptografia; redirecionar para 443"),
    135: ("RPC Windows", "execução remota em servidor sem atualização"),
    139: ("NetBIOS", "compartilhamento antigo exposto à internet"),
    445: ("SMB", "ransomware e movimento lateral (ex.: EternalBlue)"),
    1433: ("SQL Server", "banco de dados direto na internet"),
    1521: ("Oracle DB", "banco de dados direto na internet"),
    2049: ("NFS", "arquivos compartilhados sem proteção"),
    3306: ("MySQL/MariaDB", "banco de dados direto na internet"),
    3389: ("RDP", "área de trabalho remota: força bruta e falha sem patch"),
    5432: ("PostgreSQL", "banco de dados direto na internet"),
    5900: ("VNC", "tela remota com senha fraca"),
    6379: ("Redis", "geralmente sem senha: leitura e escrita livres"),
    9200: ("Elasticsearch", "dados abertos sem autenticação"),
    11211: ("Memcached", "amplificação de ataque e dados expostos"),
    27017: ("MongoDB", "banco de dados direto na internet"),
}


def classificar(porta):
    """'liberada', 'perigosa' ou 'desconhecida' (desconhecida também fecha:
    deny-by-default — só fica aberto o que foi liberado de propósito)."""
    if porta in LIBERADAS:
        return "liberada"
    if porta in PERIGOSAS:
        return "perigosa"
    return "desconhecida"


def verificar(portas):
    """Portas que devem fechar: perigosas e desconhecidas."""
    return sorted({p for p in portas if classificar(p) != "liberada"})


def auditar(portas, mosca=None):
    """Relatório completo, com a Mosca vigiando cada anomalia."""
    portas = sorted(set(portas))
    fechar, manter, detalhes = [], [], []
    for p in portas:
        tipo = classificar(p)
        if tipo == "liberada":
            manter.append(p)
            detalhes.append((p, LIBERADAS[p], "manter"))
        else:
            fechar.append(p)
            servico, risco = PERIGOSAS.get(p, ("desconhecida", "ninguém sabe quem abriu: pode ser porta escondida"))
            detalhes.append((p, servico, f"FECHAR — {risco}"))
            if mosca is not None:
                mosca.vigiar(f"porta-{p}", f"porta bloqueada aberta: {servico}")
    return {"fechar": fechar, "manter": manter, "detalhes": detalhes}


def fechar(portas, mosca=None):
    r = auditar(portas, mosca)
    return {"fechar": r["fechar"], "manter": r["manter"]}


def comandos_firewall(portas_para_fechar):
    """Comandos para o administrador aplicar (o programa não executa)."""
    cmds = []
    for p in sorted(set(portas_para_fechar)):
        cmds.append(f"sudo ufw deny {p}/tcp   # ou: sudo iptables -A INPUT -p tcp --dport {p} -j DROP")
    return cmds


def ler_portas_em_escuta(texto_proc):
    """Extrai portas em escuta (estado 0A) do conteúdo de /proc/net/tcp."""
    portas = set()
    for linha in texto_proc.splitlines()[1:]:
        partes = linha.split()
        if len(partes) < 4 or partes[3] != "0A":
            continue
        try:
            portas.add(int(partes[1].rsplit(":", 1)[1], 16))
        except (ValueError, IndexError):
            continue
    return sorted(portas)


def portas_desta_maquina():
    portas = set()
    for caminho in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(caminho, encoding="ascii") as f:
                portas.update(ler_portas_em_escuta(f.read()))
        except OSError:
            pass
    return sorted(portas)


def main(argv):
    mosca = MoscaSeguranca() if MoscaSeguranca else None  # Mosca sempre ativa 🪰
    if argv:
        portas = [int(a) for a in argv]
        origem = "lista informada"
    else:
        portas = portas_desta_maquina()
        origem = "portas em escuta nesta máquina"
    r = auditar(portas, mosca)
    print(f"Fecha Portas 🛡️🪰 — {origem}: {portas or 'nenhuma'}")
    for porta, servico, acao in r["detalhes"]:
        print(f"  {porta:>5}  {servico:<18} {acao}")
    if r["fechar"]:
        print("\nPara fechar (conferir e aplicar como administrador):")
        for c in comandos_firewall(r["fechar"]):
            print(" ", c)
        print("\nE além da porta: atualizar o servidor, trocar senha vazada e")
        print("investigar quem abriu porta desconhecida (pode ser porta escondida).")
    else:
        print("Nenhuma porta perigosa aberta. Mosca segue vigiando. 🪰")
    return r


if __name__ == "__main__":
    main(sys.argv[1:])
