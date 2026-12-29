"""
Ponto de entrada da Central de Automação Fortes (GUI Tkinter).
Garante privilégio de Administrador (obrigatório para icacls e mklink) e nitidez High-DPI.
"""
import os
import sys
import ctypes
import traceback
from tkinter import messagebox

from core.logger_config import APP_DIR, LOG_FILE, logger
from core.gui_app import AutomacaoFortesWindow


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def solicitar_administrador():
    if getattr(sys, "frozen", False):
        executavel = sys.executable
        parametros = " ".join([f'"{arg}"' for arg in sys.argv[1:]])
    else:
        executavel = sys.executable
        script = os.path.abspath(sys.argv[0])
        parametros = f'"{script}"'

    ctypes.windll.shell32.ShellExecuteW(None, "runas", executavel, parametros, str(APP_DIR), 1)
    sys.exit(0)


def ativar_nitidez_windows_dpi():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

def definir_appid_barra_tarefas():
    """Desvincula o processo do python.exe para exibir o saab.ico na barra de tarefas."""
    try:
        appid = "fortes.automacao.central.gui.2.2"
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(appid)
    except Exception:
        pass


if __name__ == "__main__":
    if os.name != "nt":
        print("Este aplicativo foi projetado para Windows.")
        sys.exit(1)

    if not is_admin():
        solicitar_administrador()

    ativar_nitidez_windows_dpi()
    definir_appid_barra_tarefas()

    try:
        app = AutomacaoFortesWindow()
        app.mainloop()
    except Exception:
        erro_completo = traceback.format_exc()
        logger.critical(erro_completo)
        messagebox.showerror(
            "Erro Crítico",
            f"Ocorreu um erro inesperado.\nDetalhes gravados em:\n{LOG_FILE}\n\n{erro_completo}",
        )
        sys.exit(1)