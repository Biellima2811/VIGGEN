"""
Módulo: database_ops.py
Objetivo: Detectar automaticamente qualquer instalação do Firebird na máquina
(via Serviços do Windows, Registro, Pastas em qualquer disco e PATH) e executar
comandos no Firebird (isql) e MSSQL (sqlcmd) restritos exclusivamente a AC.fdb / AC.mdf.
"""
import re
import shutil
import winreg
from pathlib import Path
from .logger_config import executar_comando, logger


def _procurar_isql_em_pasta(pasta_base: Path) -> Path | None:
    """Procura isql.exe tanto na raiz da versão (FB 3/4/5) quanto na subpasta bin (FB 2.x)."""
    if not pasta_base:
        return None
    for candidato in (pasta_base / "isql.exe", pasta_base / "bin" / "isql.exe"):
        if candidato.exists() and candidato.is_file():
            return candidato
    return None


def _extrair_exe_de_imagepath(image_path: str) -> Path | None:
    """Extrai o caminho limpo do executável registrado em um serviço do Windows."""
    texto = image_path.strip()
    if not texto:
        return None
    if texto.startswith('"'):
        match = re.match(r'^"([^"]+)"', texto)
        if match:
            return Path(match.group(1))
    match_exe = re.search(r"([A-Za-z]:\\.*?\.exe)", texto, re.IGNORECASE)
    if match_exe:
        return Path(match_exe.group(1))
    return None


def listar_todos_isql_detectados() -> list[str]:
    """
    Vasculha todas as possibilidades de instalação do Firebird no Windows:
    1. Serviços instalados no Windows (HKLM\\SYSTEM\\CurrentControlSet\\Services\\*Firebird*)
    2. Chaves oficiais do Firebird no Registro (64-bits e WOW6432Node 32-bits)
    3. Diretórios comuns e todas as suas subpastas (C:\\Fortes\\Firebird\\*, Program Files, D:\\...)
    4. Variável de ambiente PATH
    """
    encontrados: list[Path] = []

    # 1. Busca pelos Serviços do Windows (descobre instalações em qualquer unidade/pasta)
    try:
        chave_svcs = r"SYSTEM\CurrentControlSet\Services"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, chave_svcs) as hkey:
            total_sub = winreg.QueryInfoKey(hkey)[0]
            for i in range(total_sub):
                nome_svc = winreg.EnumKey(hkey, i)
                if "firebird" in nome_svc.lower():
                    try:
                        with winreg.OpenKey(hkey, nome_svc) as sub:
                            img, _ = winreg.QueryValueEx(sub, "ImagePath")
                            exe_svc = _extrair_exe_de_imagepath(str(img))
                            if exe_svc and exe_svc.exists():
                                pasta = exe_svc.parent
                                achado = _procurar_isql_em_pasta(pasta) or _procurar_isql_em_pasta(pasta.parent)
                                if achado and achado not in encontrados:
                                    encontrados.append(achado)
                    except OSError:
                        continue
    except OSError:
        pass

    # 2. Busca nas chaves de Registro oficiais do Firebird Project
    chaves_reg = [
        r"SOFTWARE\Firebird Project\Firebird Server\Instances",
        r"SOFTWARE\WOW6432Node\Firebird Project\Firebird Server\Instances",
    ]
    for chave in chaves_reg:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, chave) as hkey:
                qtd_val = winreg.QueryInfoKey(hkey)[1]
                for i in range(qtd_val):
                    _, pasta_inst, _ = winreg.EnumValue(hkey, i)
                    achado = _procurar_isql_em_pasta(Path(str(pasta_inst)))
                    if achado and achado not in encontrados:
                        encontrados.append(achado)
        except OSError:
            continue

    # 3. Varredura dinâmica em pastas padrão e subpastas de versões (2.1, 2.5, 3.0, 4.0, 5.0+)
    raizes = [
        Path(r"C:\Fortes\Firebird"),
        Path(r"D:\Fortes\Firebird"),
        Path(r"C:\Program Files\Firebird"),
        Path(r"C:\Program Files (x86)\Firebird"),
    ]
    for raiz in raizes:
        if raiz.exists() and raiz.is_dir():
            achado_raiz = _procurar_isql_em_pasta(raiz)
            if achado_raiz and achado_raiz not in encontrados:
                encontrados.append(achado_raiz)
            for sub in sorted(raiz.iterdir(), reverse=True):
                if sub.is_dir():
                    achado_sub = _procurar_isql_em_pasta(sub)
                    if achado_sub and achado_sub not in encontrados:
                        encontrados.append(achado_sub)

    # 4. Variável PATH do Windows
    no_path = shutil.which("isql")
    if no_path:
        p_path = Path(no_path).resolve()
        if p_path not in encontrados:
            encontrados.append(p_path)

    resultado = [str(p) for p in encontrados]
    if resultado:
        logger.info(f"Instalações do isql.exe detectadas: {resultado}")
    return resultado


def localizar_isql_firebird() -> str:
    """Retorna o melhor isql.exe encontrado na máquina ou fallback 'isql.exe'."""
    lista = listar_todos_isql_detectados()
    return lista[0] if lista else "isql.exe"


def validar_banco_ac(caminho_ou_nome: str, tipo_sgbd: str) -> tuple[bool, str]:
    """
    TRAVA DE SEGURANÇA OBRIGATÓRIA:
    Só permite execução se o banco for estritamente AC.fdb (Firebird) ou AC / AC.mdf (MSSQL).
    """
    valor = caminho_ou_nome.strip()
    if not valor:
        return False, "Informe o caminho ou nome do banco de dados."

    apenas_caminho = valor.split(":")[-1] if ":" in valor else valor
    nome_arquivo = Path(apenas_caminho).name.lower()

    if tipo_sgbd == "FIREBIRD":
        if nome_arquivo != "ac.fdb":
            return (
                False,
                f"BLOQUEIO DE SEGURANÇA: Operação permitida SOMENTE no arquivo 'AC.fdb'. "
                f"Arquivo informado: '{nome_arquivo}'.",
            )
        return True, "Banco Firebird AC.fdb validado."

    if tipo_sgbd == "MSSQL":
        if valor.lower() != "ac" and nome_arquivo != "ac.mdf":
            return (
                False,
                f"BLOQUEIO DE SEGURANÇA: Operação permitida SOMENTE no banco 'AC' ou 'AC.mdf'. "
                f"Valor informado: '{valor}'.",
            )
        return True, "Banco MSSQL AC validado."

    return False, "Tipo de SGBD inválido."


def executar_sql_firebird(
    isql_exe: str,
    conexao_banco: str,
    usuario_db: str,
    senha_db: str,
    acao: str,
) -> tuple[bool, str]:
    """Executa consultas/updates do Agente Nuvem no Firebird via isql."""
    valido, msg_val = validar_banco_ac(conexao_banco, "FIREBIRD")
    if not valido:
        return False, f"[BLOQUEADO] {msg_val}"

    comandos_sql = ["SET HEADING ON;"]
    if acao == "CONSULTAR":
        comandos_sql.append("SELECT CODIGO, VALOR FROM CFG WHERE CODIGO LIKE '%AGENTE%';")
    elif acao == "ATIVAR_NUVEM":
        comandos_sql.append(
            "UPDATE OR INSERT INTO CFG (CODIGO, VALOR) VALUES ('USARAGENTENUVEM', '1') MATCHING (CODIGO);"
        )
        comandos_sql.append("COMMIT;")
        comandos_sql.append("SELECT CODIGO, VALOR FROM CFG WHERE CODIGO LIKE '%AGENTE%';")
    elif acao == "LIMPAR_INSTANCIA":
        comandos_sql.append("UPDATE CFG SET VALOR = '' WHERE (CODIGO = 'AGENTEIDINSTANCIA');")
        comandos_sql.append("COMMIT;")
        comandos_sql.append("SELECT CODIGO, VALOR FROM CFG WHERE CODIGO LIKE '%AGENTE%';")
    elif acao == "COMPLETO":
        comandos_sql.append("SELECT CODIGO, VALOR FROM CFG WHERE CODIGO LIKE '%AGENTE%';")
        comandos_sql.append(
            "UPDATE OR INSERT INTO CFG (CODIGO, VALOR) VALUES ('USARAGENTENUVEM', '1') MATCHING (CODIGO);"
        )
        comandos_sql.append("UPDATE CFG SET VALOR = '' WHERE (CODIGO = 'AGENTEIDINSTANCIA');")
        comandos_sql.append("COMMIT;")
        comandos_sql.append("SELECT CODIGO, VALOR FROM CFG WHERE CODIGO LIKE '%AGENTE%';")

    comandos_sql.append("QUIT;")
    script_stdin = "\n".join(comandos_sql) + "\n"

    cmd = [isql_exe, "-quiet", "-user", usuario_db, "-password", senha_db, conexao_banco]
    cod, saida = executar_comando(cmd, mascarar_senha=True, entrada_stdin=script_stdin)

    ok = cod == 0 and "SQLSTATE" not in saida.upper() and "STATEMENT FAILED" not in saida.upper()
    prefixo = "[OK - FIREBIRD]" if ok else "[ERRO - FIREBIRD]"
    return ok, f"{prefixo}\nSQL Executado:\n{script_stdin.strip()}\n\nRetorno do isql:\n{saida or '(Concluído sem alertas)'}"


def executar_sql_mssql(
    servidor_instancia: str,
    banco_ou_mdf: str,
    usar_auth_windows: bool,
    usuario_db: str,
    senha_db: str,
    acao: str,
) -> tuple[bool, str]:
    """Executa consultas/updates do Agente Nuvem no SQL Server via sqlcmd."""
    valido, msg_val = validar_banco_ac(banco_ou_mdf, "MSSQL")
    if not valido:
        return False, f"[BLOQUEADO] {msg_val}"

    blocos_sql = []
    if acao == "CONSULTAR":
        blocos_sql.append("SELECT Codigo, Valor FROM cfg WHERE Codigo LIKE '%AGENTE%';")
    elif acao == "ATIVAR_NUVEM":
        blocos_sql.append(
            "IF EXISTS (SELECT 1 FROM cfg WHERE Codigo = 'USARAGENTENUVEM') "
            "UPDATE cfg SET Valor = '1' WHERE Codigo = 'USARAGENTENUVEM' "
            "ELSE INSERT INTO cfg (Codigo, Valor) VALUES ('USARAGENTENUVEM', 1);"
        )
        blocos_sql.append("SELECT Codigo, Valor FROM cfg WHERE Codigo LIKE '%AGENTE%';")
    elif acao == "LIMPAR_INSTANCIA":
        blocos_sql.append("UPDATE CFG SET VALOR = '' WHERE (CODIGO = 'AGENTEIDINSTANCIA');")
        blocos_sql.append("SELECT Codigo, Valor FROM cfg WHERE Codigo LIKE '%AGENTE%';")
    elif acao == "COMPLETO":
        blocos_sql.append(
            "IF EXISTS (SELECT 1 FROM cfg WHERE Codigo = 'USARAGENTENUVEM') "
            "UPDATE cfg SET Valor = '1' WHERE Codigo = 'USARAGENTENUVEM' "
            "ELSE INSERT INTO cfg (Codigo, Valor) VALUES ('USARAGENTENUVEM', 1);"
        )
        blocos_sql.append("UPDATE CFG SET VALOR = '' WHERE (CODIGO = 'AGENTEIDINSTANCIA');")
        blocos_sql.append("SELECT Codigo, Valor FROM cfg WHERE Codigo LIKE '%AGENTE%';")

    query_final = " ".join(blocos_sql)
    cmd = ["sqlcmd", "-S", servidor_instancia, "-d", "AC", "-W", "-b"]

    if usar_auth_windows:
        cmd.append("-E")
    else:
        cmd.extend(["-U", usuario_db, "-P", senha_db])

    cmd.extend(["-Q", query_final])

    cod, saida = executar_comando(cmd, mascarar_senha=True)
    ok = cod == 0
    prefixo = "[OK - MSSQL]" if ok else "[ERRO - MSSQL]"
    return ok, f"{prefixo}\nSQL Executado:\n{query_final}\n\nRetorno do sqlcmd:\n{saida or '(Concluído)'}"