"""
Módulo: logger_config.py
Objetivo: Configurar o arquivo de log, localizar recursos estáticos (assets/saab.ico)
e executar comandos do Windows com segurança sem erros de tipo.
"""
import sys
import logging
import subprocess
from pathlib import Path

Assinatura_de_Credito = "Desenvolvido por Gabriel Levi - Nuvem Fortes Tecnologia"


def obter_pasta_app() -> Path:
    """Retorna a pasta real onde está o .exe (PyInstaller) ou a raiz do projeto (.py)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def obter_caminho_recurso(caminho_relativo: str) -> Path:
    r"""Localiza arquivos da pasta assets tanto no VS Code quanto no .exe (--onefile)."""
    if hasattr(sys, "_MEIPASS"):
        base = Path(sys._MEIPASS)
    else:
        base = Path(__file__).resolve().parent.parent
    return base / caminho_relativo


APP_DIR = obter_pasta_app()
LOG_FILE = APP_DIR / "log_execucao.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[logging.FileHandler(LOG_FILE, encoding="utf-8")],
)
logger = logging.getLogger("ViggenFortes")


def executar_comando(
    cmd_lista: list[str],
    mascarar_senha: bool = False,
    entrada_stdin: str | None = None,
    encoding_saida: str = "cp850",
) -> tuple[int, str]:
    """
    Executa um comando no Windows ocultando janelas extras e devolve SEMPRE:
    (codigo_de_retorno: int, texto_de_saida: str).
    """
    cmd_limpo = [str(item) for item in cmd_lista]

    if mascarar_senha:
        itens_log = []
        ocultar_proximo = False
        for item in cmd_limpo:
            if ocultar_proximo:
                itens_log.append("******")
                ocultar_proximo = False
            elif item.lower().startswith("/pass:"):
                itens_log.append("/pass:******")
            elif item in ("-password", "-P"):
                itens_log.append(item)
                ocultar_proximo = True
            else:
                itens_log.append(item)
        cmd_texto_log = " ".join(itens_log)
    else:
        cmd_texto_log = " ".join(cmd_limpo)

    logger.info(f"CMD: {cmd_texto_log}")
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        resultado = subprocess.run(
            cmd_limpo,
            input=entrada_stdin,
            capture_output=True,
            text=True,
            encoding=encoding_saida,
            errors="replace",
            creationflags=creation_flags,
        )
        out_txt = resultado.stdout or ""
        err_txt = resultado.stderr or ""
        saida = f"{out_txt}\n{err_txt}".strip()

        logger.info(f"Retorno [{resultado.returncode}]: {saida or '(sem saída)'}")
        return int(resultado.returncode), saida
    except FileNotFoundError:
        erro = f"Executável não encontrado no Windows: '{cmd_limpo[0]}'"
        logger.error(erro)
        return -1, erro
    except Exception as exc:
        erro = f"Erro inesperado ao rodar comando: {exc}"
        logger.exception(erro)
        return -1, erro