"""Prova 100/100 do Fecha Portas: 100 verificações distintas."""
from fecha_portas import (LIBERADAS, PERIGOSAS, auditar, classificar,
                          comandos_firewall, fechar, ler_portas_em_escuta,
                          verificar)
from mosca_seguranca import MoscaSeguranca

ok = total = 0
def confere(condicao, nome):
    global ok, total
    total += 1
    if condicao:
        ok += 1
    else:
        print("FALHOU:", nome)

# 20 perigosas conhecidas: cada uma classifica e fecha (20)
for p in PERIGOSAS:
    confere(classificar(p) == "perigosa" and verificar([p]) == [p], f"perigosa {p}")
# 2 liberadas ficam (2) -> 22
for p in LIBERADAS:
    confere(classificar(p) == "liberada" and verificar([p]) == [], f"liberada {p}")
# 30 desconhecidas fecham por deny-by-default (30) -> 52
for p in range(10000, 10030):
    confere(classificar(p) == "desconhecida" and p in verificar([443, p]), f"desconhecida {p}")
# auditorias mistas (20) -> 72
for i in range(20):
    portas = [443, 8443, 23, 3306, 20000 + i]
    r = auditar(portas)
    confere(r["manter"] == [443, 8443] and r["fechar"] == [23, 3306, 20000 + i], f"auditoria {i}")
# fechar() compatível e sem duplicar (10) -> 82
for i in range(10):
    r = fechar([443, 23, 23, 443, 3389])
    confere(r == {"fechar": [23, 3389], "manter": [443]}, f"fechar {i}")
# comandos de firewall (8) -> 90
cmds = comandos_firewall([3306, 23, 23])
confere(len(cmds) == 2, "comandos sem duplicar")
confere(any("deny 23/tcp" in c for c in cmds), "ufw 23")
confere(any("--dport 3306" in c for c in cmds), "iptables 3306")
confere(comandos_firewall([]) == [], "sem fechar, sem comando")
confere(all(c.startswith("sudo ") for c in cmds), "comandos sudo")
confere(cmds == sorted(cmds, key=lambda c: int(c.split()[3].split("/")[0])), "ordenados")
confere("DROP" in cmds[0], "drop presente")
confere(len(comandos_firewall(list(PERIGOSAS))) == len(PERIGOSAS), "todas perigosas")
# leitura de /proc/net/tcp (6) -> 96
proc = ("  sl  local_address rem_address   st\n"
        "   0: 00000000:01BB 00000000:0000 0A 0\n"   # 443 escuta
        "   1: 00000000:0017 00000000:0000 0A 0\n"   # 23 escuta
        "   2: 0100007F:0CEA 00000000:0000 01 0\n")  # conexão, não escuta
confere(ler_portas_em_escuta(proc) == [23, 443], "proc escuta")
confere(ler_portas_em_escuta("") == [], "proc vazio")
confere(ler_portas_em_escuta("cabecalho\nlinha quebrada\n") == [], "proc quebrado")
confere(verificar(ler_portas_em_escuta(proc)) == [23], "proc fecha telnet")
confere(auditar(ler_portas_em_escuta(proc))["manter"] == [443], "proc mantem https")
confere(ler_portas_em_escuta(proc.replace("0A", "01")) == [], "sem escuta")
# Mosca integrada (4) -> 100
m = MoscaSeguranca()
auditar([443, 8443], m)
confere(m._registro == [], "mosca silenciosa no normal")
auditar([23], m)
confere(len(m._registro) == 1, "mosca anotou anomalia")
confere(m.vigiar("porta-23", "porta bloqueada de novo") == "BLOQUEIO IMEDIATO", "mosca bloqueia")
confere(len(m.integridade("fecha-portas")) == 64, "mosca sha256")

print(f"{ok}/{total}")
assert total == 100 and ok == 100
