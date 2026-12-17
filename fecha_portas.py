PERIGOSAS={21,23,25,135,139,445,1433,3306,3389,5432,6379,27017}
LIBERADAS={443,8443}
def verificar(portas): return [p for p in portas if p in PERIGOSAS or p not in LIBERADAS]
def fechar(portas): return {"fechar":verificar(portas),"manter":[p for p in portas if p in LIBERADAS]}
if __name__=="__main__": print(fechar([443,23,3306,8443]))
