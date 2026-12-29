r"""
Módulo: network_ops.py
Objetivo: Operações de Rede (cmdkey, net use), Links Simbólicos (mklink /D),
Grupo de Segurança NTFS + Desabilitar Herança em C:\Fortes (icacls),
Teste TCP Porta 445 e abertura de CMD interativo.
"""
import os
import subprocess
from pathlib import Path
from .logger_config import executar_comando, logger

PASTA_RAIZ_FORTES = Path(r"C:\Fortes")

SISTEMAS_MKLINK = {
    "AC": [
        {"local": r"C:\Fortes\AC\Usuarios", "subcaminho": r"Fortes\AC\Usuarios"},
    ],
    "Patrio": [
        {"local": r"C:\Fortes\Patrio\Usuarios", "subcaminho": r"Fortes\Patrio\Usuarios"},
    ],
    "Ponto (Usuarios + config)": [
        {"local": r"C:\Fortes\Ponto\Usuarios", "subcaminho": r"Fortes\Ponto\Usuarios"},
        {"local": r"C:\Fortes\Ponto\config", "subcaminho": r"Fortes\Ponto\config"},
    ],
}


def aplicar_seguranca_pasta_fortes(
    grupo_seguranca: str,
    ambiente: str = "AutoSky",
    pasta_alvo: Path = PASTA_RAIZ_FORTES,
) -> tuple[bool, str]:
    r"""
    Configura permissões NTFS na pasta C:\Fortes:
    1. Cria C:\Fortes caso ainda não exista.
    2. Adiciona o Grupo de Segurança com Controle Total em
       'Esta pasta, subpastas e arquivos' -> (OI)(CI)F.
    3. Desabilita a herança convertendo permissões herdadas em explícitas (/inheritance:d),
       preservando SYSTEM e Administrators.
    """
    grupo = grupo_seguranca.strip()
    if not grupo:
        return False, "[AVISO] Digite ou cole o nome do Grupo de Segurança antes de adicionar."

    try:
        pasta_alvo.mkdir(parents=True, exist_ok=True)
    except Exception as exc:
        return False, f"[ERRO] Não foi possível criar ou acessar '{pasta_alvo}': {exc}"

    mensagens = []

    candidatos = [grupo]
    if "\\" not in grupo and "@" not in grupo:
        dominio_atual = os.environ.get("USERDOMAIN", "").strip()
        maquina_atual = os.environ.get("COMPUTERNAME", "").strip()

        if "autosky" in grupo.lower() or ambiente == "AutoSky":
            prefixos = ["AUTOSKY", dominio_atual, "FORTES", "fortes.local"]
        else:
            prefixos = ["FORTES", "fortes.local", dominio_atual, "AUTOSKY"]

        for pref in prefixos:
            if pref and pref.upper() != maquina_atual.upper():
                composto = f"{pref}\\{grupo}"
                if composto not in candidatos:
                    candidatos.append(composto)

    # Etapa 1: Concede Controle Total recursivo (OI)(CI)F ao grupo
    grupo_aplicado = None
    ultimo_erro = ""

    for candidato in candidatos:
        regra = f"{candidato}:(OI)(CI)F"
        cod_g, out_g = executar_comando(["icacls", str(pasta_alvo), "/grant:r", regra])
        if cod_g == 0:
            grupo_aplicado = candidato
            break
        ultimo_erro = out_g

    if not grupo_aplicado:
        return (
            False,
            f"[ERRO] O Windows/AD não localizou o grupo '{grupo}'.\n"
            f"Verifique se o nome está exato. Retorno do icacls: {ultimo_erro}",
        )

    mensagens.append(
        f"[OK] Grupo '{grupo_aplicado}' adicionado em '{pasta_alvo}' com Controle Total (Esta pasta, subpastas e arquivos)."
    )

    # Etapa 2: Desabilita a herança convertendo as permissões atuais em explícitas (/inheritance:d)
    cod_h, out_h = executar_comando(["icacls", str(pasta_alvo), "/inheritance:d"])
    if cod_h == 0:
        mensagens.append(f"[OK] Herança desabilitada com sucesso em '{pasta_alvo}' (permissões convertidas).")
        return True, "\n".join(mensagens)

    mensagens.append(f"[ERRO] Grupo adicionado, mas falhou ao desabilitar herança: {out_h}")
    return False, "\n".join(mensagens)


def verificar_status_ambiente(alvos: list[str], letra_unidade: str, links: list[dict]) -> dict:
    """Consulta rapidamente o Windows para atualizar os indicadores da interface."""
    _, saida_cmdkey = executar_comando(["cmdkey", "/list"])

    credenciais = {}
    for alvo in alvos:
        if alvo:
            credenciais[alvo] = alvo.lower() in saida_cmdkey.lower()

    cod_net, saida_net = executar_comando(["net", "use", letra_unidade])
    unidade_conectada = cod_net == 0
    detalhe_unidade = "Não mapeada"
    if unidade_conectada:
        for linha in saida_net.splitlines():
            if "\\\\" in linha:
                detalhe_unidade = linha.strip()
                break

    status_links = []
    for item in links:
        caminho_local = Path(item["local"])
        if caminho_local.is_symlink():
            try:
                destino = os.readlink(str(caminho_local))
            except Exception:
                destino = "Ativo"
            status_links.append((item["local"], "LINK ATIVO", destino))
        elif caminho_local.exists():
            status_links.append((item["local"], "PASTA COMUM", "Existe como pasta normal"))
        else:
            status_links.append((item["local"], "AUSENTE", "Link ainda não criado"))

    return {
        "credenciais": credenciais,
        "unidade_ok": unidade_conectada,
        "unidade_detalhe": detalhe_unidade,
        "links": status_links,
    }


def adicionar_credenciais(alvos: list[str], usuario: str, senha: str) -> list[str]:
    """Salva usuário e senha no Gerenciador de Credenciais do Windows (cmdkey)."""
    mensagens = []
    for alvo in alvos:
        if not alvo:
            continue
        cod, out = executar_comando(
            ["cmdkey", f"/add:{alvo}", f"/user:{usuario}", f"/pass:{senha}"],
            mascarar_senha=True,
        )
        if cod == 0:
            mensagens.append(f"[OK] Credencial salva para {alvo} (usuário: {usuario})")
        else:
            mensagens.append(f"[ERRO] Falha ao salvar credencial em {alvo}: {out}")
    return mensagens


def mapear_unidade(servidor: str, compartilhamento: str, letra: str) -> tuple[bool, str]:
    """Mapeia a unidade de rede persistente."""
    unc = rf"\\{servidor}\{compartilhamento}"
    cod, out = executar_comando(["net", "use", letra, unc, "/persistent:yes"])
    if cod == 0:
        return True, f"[OK] Unidade {letra} mapeada em {unc}"
    return False, f"[ERRO] Falha ao mapear {letra} em {unc}: {out}"


def limpar_unidade_e_credenciais(alvos: list[str], letra: str) -> list[str]:
    """Remove o mapeamento da unidade e limpa as credenciais dos alvos informados."""
    mensagens = []
    cod_u, out_u = executar_comando(["net", "use", letra, "/delete", "/y"])
    if cod_u == 0:
        mensagens.append(f"[OK] Unidade {letra} desconectada.")
    else:
        mensagens.append(f"[INFO] Unidade {letra}: {out_u}")

    for alvo in alvos:
        if not alvo:
            continue
        cod_c, out_c = executar_comando(["cmdkey", f"/delete:{alvo}"])
        if cod_c == 0:
            mensagens.append(f"[OK] Credencial removida: {alvo}")
        else:
            mensagens.append(f"[INFO] Credencial {alvo}: {out_c}")
    return mensagens


def criar_links_simbolicos(servidor: str, links: list[dict]) -> list[str]:
    r"""Cria os links simbólicos em C:\Fortes\<Sistema>\... apontando para \\SERVIDOR\Fortes\..."""
    mensagens = []
    for item in links:
        local = Path(item["local"])
        destino = rf"\\{servidor}\{item['subcaminho']}"

        try:
            local.parent.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            mensagens.append(f"[ERRO] Não foi possível criar pasta pai '{local.parent}': {exc}")
            continue

        if local.is_symlink():
            executar_comando(["cmd", "/c", "rmdir", str(local)])
        elif local.exists():
            mensagens.append(
                f"[ATENÇÃO] '{local}' já existe como PASTA COMUM no disco C:! "
                "Renomeie ou apague manualmente antes de criar o MKLINK."
            )
            continue

        cod, out = executar_comando(["cmd", "/c", "mklink", "/D", str(local), destino])
        if cod == 0:
            mensagens.append(f"[OK] MKLINK criado: {local} ==> {destino}")
        else:
            mensagens.append(f"[ERRO] Falha no MKLINK ({local}): {out}")

    return mensagens


def testar_porta_tcp_445(servidor: str, porta: int = 445) -> tuple[bool, str]:
    """Executa Test-NetConnection -ComputerName <IP> -Port 445 via PowerShell."""
    comando_ps = f'Test-NetConnection -ComputerName "{servidor}" -Port {porta}'
    _, out = executar_comando(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", comando_ps]
    )
    sucesso = "TcpTestSucceeded : True" in out or "TcpTestSucceeded: True" in out
    return sucesso, out


def abrir_cmd_maquina(servidor: str, letra_unidade: str) -> str:
    r"""Abre uma janela interativa do CMD já posicionada na unidade mapeada ou C:\."""
    pasta_inicial = f"{letra_unidade}\\" if Path(f"{letra_unidade}\\").exists() else "C:\\"
    titulo = f"CMD Fortes - Alvo: {servidor}"
    logger.info(f"Abrindo CMD interativo para {servidor} (pasta inicial: {pasta_inicial})")

    comando = (
        f'start "{titulo}" cmd /K '
        f'"echo ===================================================== & '
        f'echo  TERMINAL CONECTADO - ALVO: {servidor} & '
        f'echo  Para PowerShell remoto: Enter-PSSession -ComputerName {servidor} & '
        f'echo ===================================================== & '
        f'cd /d {pasta_inicial}"'
    )
    subprocess.Popen(comando, shell=True)
    return f"[OK] Janela do CMD aberta (Diretório inicial: {pasta_inicial})."