"""
Módulo: gui_app.py
Objetivo: Construir a interface gráfica moderna em Tkinter (ttk) com:
- Adaptação automática AutoSky (IP\\Parceiro) vs fortes.local (fortes\\USUARIO)
- Entry único + Botão ao lado para adicionar Grupo de Segurança e Desabilitar Herança em C:\\Fortes
- Rotina Completa 100% automatizada (Credenciais + Rede + Segurança C:\\Fortes + MKLINK)
- Diagnóstico TCP 445, CMD interativo e Aba Banco AC (Firebird auto-detectado + MSSQL)
"""
import os
import threading
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from .logger_config import Assinatura_de_Credito, LOG_FILE, obter_caminho_recurso
try:
    from PIL import Image, ImageTk
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False

from .network_ops import (
    SISTEMAS_MKLINK,
    aplicar_seguranca_pasta_fortes,
    verificar_status_ambiente,
    adicionar_credenciais,
    mapear_unidade,
    limpar_unidade_e_credenciais,
    criar_links_simbolicos,
    testar_porta_tcp_445,
    abrir_cmd_maquina,
)
from .database_ops import (
    localizar_isql_firebird,
    listar_todos_isql_detectados,
    executar_sql_firebird,
    executar_sql_mssql,
)


class AutomacaoFortesWindow(tk.Tk):
    """Janela Principal da Central de Automação Fortes."""

    def __init__(self):
        super().__init__()
        self.title("VIGGEN")
        self.geometry("1040x800")
        self.minsize(960, 730)
        self.configure(bg="#F1F5F9")
        
        self.logo_header_img = None  # Mantém referência na memória para o Tkinter não apagar a imagem
        self._aplicar_icone_janela()

        self.lista_isql = listar_todos_isql_detectados()
        self._configurar_estilos()
        self._criar_variaveis()
        self._montar_layout()

        resumo_isql = self.var_fb_isql.get()
        self._escrever_console(
            f"Sistema iniciado em Modo Administrador.\n"
            f"Firebird (isql) detectado automaticamente: {resumo_isql}\n"
            f"Log ativo: {LOG_FILE}\n"
        )
    
    # ------------------------------------------------------------------
    # Estilos Visuais
    # ------------------------------------------------------------------
    def _aplicar_icone_janela(self):
        """Define o assets/saab.ico na barra de título da janela e na barra de tarefas."""
        caminho_ico = obter_caminho_recurso("assets/saab.ico")
        if caminho_ico.exists():
            try:
                self.iconbitmap(default=str(caminho_ico))
            except Exception:
                pass

    def _configurar_estilos(self):
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        style.configure("TFrame", background="#F1F5F9")
        style.configure("Card.TLabelframe", background="#FFFFFF", borderwidth=1, relief="solid")
        style.configure(
            "Card.TLabelframe.Label",
            background="#FFFFFF",
            foreground="#0F172A",
            font=("Segoe UI", 10, "bold"),
        )
        style.configure("TLabel", background="#FFFFFF", foreground="#1E293B", font=("Segoe UI", 9))

        style.configure("TNotebook", background="#F1F5F9", borderwidth=0)
        style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(16, 8))
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#2563EB")],
            foreground=[("selected", "#FFFFFF")],
        )

        botoes = {
            "Primary.TButton": ("#2563EB", "#1D4ED8"),
            "Success.TButton": ("#16A34A", "#15803D"),
            "Warning.TButton": ("#D97706", "#B45309"),
            "Danger.TButton":  ("#DC2626", "#B91C1C"),
            "Dark.TButton":    ("#334155", "#1E293B"),
        }
        for nome, (cor_normal, cor_ativa) in botoes.items():
            style.configure(
                nome,
                background=cor_normal,
                foreground="#FFFFFF",
                font=("Segoe UI", 9, "bold"),
                padding=(10, 6),
                borderwidth=0,
            )
            style.map(nome, background=[("active", cor_ativa), ("disabled", "#94A3B8")])
    

    # ------------------------------------------------------------------
    # Variáveis e Auto-Preenchimento Inteligente (AutoSky vs fortes.local)
    # ------------------------------------------------------------------
    def _criar_variaveis(self):
        self.var_ambiente = tk.StringVar(value="AutoSky")
        self.var_ip_principal = tk.StringVar(value="")
        self.var_ip_extra = tk.StringVar(value="")
        self.var_usuario_rede = tk.StringVar(value="")
        self.var_senha_rede = tk.StringVar(value="")
        self.var_compartilhamento = tk.StringVar(value="Fortes")
        self.var_letra = tk.StringVar(value="F:")
        self.var_sistema = tk.StringVar(value="AC")

        # Grupo de Segurança NTFS para C:\Fortes
        self.var_grupo_seguranca = tk.StringVar(value="")

        # Indicadores de Status
        self.var_st_cred = tk.StringVar(value="Aguardando consulta...")
        self.var_st_unid = tk.StringVar(value="Aguardando consulta...")
        self.var_st_link = tk.StringVar(value="Aguardando consulta...")

        # Variáveis Firebird (AC.fdb)
        self.var_fb_isql = tk.StringVar(value=localizar_isql_firebird())
        self.var_fb_banco = tk.StringVar(value=r"localhost/3050:C:\Fortes\Dados\AC.fdb")
        self.var_fb_user = tk.StringVar(value="SYSDBA")
        self.var_fb_pass = tk.StringVar(value="masterkey")

        # Variáveis SQL Server (AC / AC.mdf)
        self.var_ms_servidor = tk.StringVar(value="localhost")
        self.var_ms_banco = tk.StringVar(value="AC")
        self.var_ms_win_auth = tk.BooleanVar(value=False)
        self.var_ms_user = tk.StringVar(value="sa")
        self.var_ms_pass = tk.StringVar(value="")

        # Gatilhos automáticos de sugestão de usuário/ambiente
        self.var_ip_principal.trace_add("write", self._sugerir_usuario_por_ambiente)
        self.var_ambiente.trace_add("write", self._ao_trocar_ambiente)
        self.var_grupo_seguranca.trace_add("write", self._detectar_ambiente_pelo_grupo)

    def _obter_usuario_sugerido_fortes_local(self) -> str:
        """Se estiver logado com conta pessoal no Windows, aproveita o nome; senão usa USUARIO."""
        user_win = os.environ.get("USERNAME", "").strip()
        if user_win and user_win.lower() not in ("parceiro", "administrador", "administrator"):
            return rf"fortes\{user_win}"
        return r"fortes\USUARIO"

    def _ao_trocar_ambiente(self, *_):
        amb = self.var_ambiente.get()
        ip = self.var_ip_principal.get().strip().lstrip("\\")
        if amb == "AutoSky":
            self.var_usuario_rede.set(rf"{ip}\Parceiro" if ip else "Parceiro")
        else:
            self.var_usuario_rede.set(self._obter_usuario_sugerido_fortes_local())

    def _sugerir_usuario_por_ambiente(self, *_):
        if self.var_ambiente.get() == "AutoSky":
            ip = self.var_ip_principal.get().strip().lstrip("\\")
            atual = self.var_usuario_rede.get().strip()
            if ip and (not atual or atual == "Parceiro" or atual.lower().endswith("\\parceiro")):
                self.var_usuario_rede.set(rf"{ip}\Parceiro")

    def _detectar_ambiente_pelo_grupo(self, *_):
        """Se colar um grupo com '(autosky.com)', seleciona AutoSky automaticamente."""
        grp = self.var_grupo_seguranca.get().lower()
        if "autosky.com" in grp or grp.startswith("autosky\\"):
            if self.var_ambiente.get() != "AutoSky":
                self.var_ambiente.set("AutoSky")
        elif grp.startswith("fortes\\") or "fortes.local" in grp:
            if self.var_ambiente.get() != "fortes.local":
                self.var_ambiente.set("fortes.local")

    # ------------------------------------------------------------------
    # Montagem da Interface
    # ------------------------------------------------------------------
    def _montar_layout(self):
        # 1. Cabeçalho
        header = tk.Frame(self, bg="#0F172A", height=66)
        header.pack(fill="x")
        caminho_ico = obter_caminho_recurso("assets/saab.ico")
        if HAS_PILLOW and caminho_ico.exists():
            try:
                img_pil = Image.open(caminho_ico).resize((40, 40), Image.Resampling.LANCZOS)
                self.logo_header_img = ImageTk.PhotoImage(img_pil)
                tk.Label(header, image=self.logo_header_img, bg="#0F172A").pack(
                    side="left", padx=(18, 12), pady=10
                )
            except Exception:
                pass
        textos_header = tk.Frame(header, bg="#0F172A")
        textos_header.pack(side="left", fill="x", pady=10)
        
        tk.Label(
            header,
            text="Migrador de Ambiente Micro -> Scaling",
            bg="#0F172A",
            fg="#F8FAFC",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w", padx=18, pady=(10, 0))
        tk.Label(
            header,
            text="Suporte integrado AutoSky (Parceiro) e Domínio fortes.local (fortes\\USUARIO) | Modo Administrador",
            bg="#0F172A",
            fg="#94A3B8",
            font=("Segoe UI", 9),
        ).pack(anchor="w", padx=18, pady=(0, 10))

        # 2. Abas
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(8, 6))

        aba_rede = ttk.Frame(self.notebook)
        aba_banco = ttk.Frame(self.notebook)
        self.notebook.add(aba_rede, text="  1. Rede, Permissão C:\\Fortes & MKLINK  ")
        self.notebook.add(aba_banco, text="  2. Banco de Dados AC (Firebird / MSSQL)  ")

        self._montar_aba_rede(aba_rede)
        self._montar_aba_banco(aba_banco)

        # 3. Console de Saída
        frame_console = ttk.LabelFrame(self, text=" Console de Execução e Auditoria ", style="Card.TLabelframe")
        frame_console.pack(fill="both", expand=True, padx=14, pady=(0, 6))

        barra_console = tk.Frame(frame_console, bg="#FFFFFF")
        barra_console.pack(fill="x", padx=8, pady=(4, 0))
        ttk.Button(barra_console, text="Limpar Console", style="Dark.TButton", command=self._limpar_console).pack(side="right")

        self.txt_console = tk.Text(
            frame_console,
            height=8,
            bg="#0F172A",
            fg="#E2E8F0",
            insertbackground="#FFFFFF",
            font=("Consolas", 9),
            relief="flat",
            padx=10,
            pady=8,
        )
        scroll = ttk.Scrollbar(frame_console, command=self.txt_console.yview)
        self.txt_console.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y", pady=6, padx=(0, 6))
        self.txt_console.pack(fill="both", expand=True, padx=(8, 0), pady=6)

        # 4. Rodapé Institucional
        footer = tk.Frame(self, bg="#1E293B")
        footer.pack(fill="x", side="bottom")
        tk.Label(
            footer,
            text=Assinatura_de_Credito,
            bg="#1E293B",
            fg="#38BDF8",
            font=("Segoe UI", 9, "bold"),
            pady=5,
        ).pack()

    def _montar_aba_rede(self, parent):
        # Card 1: Formulário do Servidor e Ambiente
        card_form = ttk.LabelFrame(parent, text=" Dados do Ambiente, Servidor e Credenciais ", style="Card.TLabelframe")
        card_form.pack(fill="x", padx=10, pady=(8, 6))

        grid = tk.Frame(card_form, bg="#FFFFFF")
        grid.pack(fill="x", padx=12, pady=8)
        for col in (1, 3):
            grid.columnconfigure(col, weight=1)

        # Linha 0: Seletor de Ambiente (AutoSky vs fortes.local)
        ttk.Label(grid, text="Ambiente / Domínio:*").grid(row=0, column=0, sticky="w", pady=4, padx=(0, 8))
        frame_amb = tk.Frame(grid, bg="#FFFFFF")
        frame_amb.grid(row=0, column=1, columnspan=3, sticky="w", pady=4)
        tk.Radiobutton(
            frame_amb,
            text="AutoSky (usa SERVIDOR\\Parceiro)",
            variable=self.var_ambiente,
            value="AutoSky",
            bg="#FFFFFF",
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, 20))
        tk.Radiobutton(
            frame_amb,
            text="Domínio fortes.local (usa fortes\\USUARIO)",
            variable=self.var_ambiente,
            value="fortes.local",
            bg="#FFFFFF",
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        # Linha 1: IPs
        ttk.Label(grid, text="IP ou Hostname Principal:*").grid(row=1, column=0, sticky="w", pady=4, padx=(0, 8))
        ttk.Entry(grid, textvariable=self.var_ip_principal, font=("Segoe UI", 10)).grid(row=1, column=1, sticky="ew", pady=4, padx=(0, 16))

        ttk.Label(grid, text="2º IP p/ Credencial (opcional):").grid(row=1, column=2, sticky="w", pady=4, padx=(0, 8))
        ttk.Entry(grid, textvariable=self.var_ip_extra, font=("Segoe UI", 10)).grid(row=1, column=3, sticky="ew", pady=4)

        # Linha 2: Usuário e Senha
        ttk.Label(grid, text="Usuário de Rede:*").grid(row=2, column=0, sticky="w", pady=4, padx=(0, 8))
        ttk.Entry(grid, textvariable=self.var_usuario_rede, font=("Segoe UI", 10)).grid(row=2, column=1, sticky="ew", pady=4, padx=(0, 16))

        ttk.Label(grid, text="Senha de Rede:*").grid(row=2, column=2, sticky="w", pady=4, padx=(0, 8))
        ttk.Entry(grid, textvariable=self.var_senha_rede, show="*", font=("Segoe UI", 10)).grid(row=2, column=3, sticky="ew", pady=4)

        # Linha 3: Compartilhamento e Sistema MKLINK
        ttk.Label(grid, text="Compartilhamento / Unidade:").grid(row=3, column=0, sticky="w", pady=4, padx=(0, 8))
        sub_map = tk.Frame(grid, bg="#FFFFFF")
        sub_map.grid(row=3, column=1, sticky="ew", pady=4, padx=(0, 16))
        ttk.Entry(sub_map, textvariable=self.var_compartilhamento, width=18).pack(side="left", padx=(0, 6))
        ttk.Combobox(sub_map, textvariable=self.var_letra, values=["F:", "G:", "H:", "Z:"], width=5, state="readonly").pack(side="left")

        ttk.Label(grid, text="Sistema MKLINK (C:\\Fortes):").grid(row=3, column=2, sticky="w", pady=4, padx=(0, 8))
        ttk.Combobox(
            grid,
            textvariable=self.var_sistema,
            values=list(SISTEMAS_MKLINK.keys()),
            state="readonly",
            font=("Segoe UI", 9, "bold"),
        ).grid(row=3, column=3, sticky="ew", pady=4)

        # Card 2: Segurança NTFS da Pasta C:\Fortes (Entry único + Botão Adicionar ao lado)
        card_acl = ttk.LabelFrame(
            parent,
            text=" Segurança da Pasta C:\\Fortes (Controle Total + Desabilitar Herança) ",
            style="Card.TLabelframe",
        )
        card_acl.pack(fill="x", padx=10, pady=(0, 6))

        linha_acl = tk.Frame(card_acl, bg="#FFFFFF")
        linha_acl.pack(fill="x", padx=12, pady=8)

        ttk.Label(linha_acl, text="Grupo de Segurança:").pack(side="left", padx=(0, 8))
        ttk.Entry(linha_acl, textvariable=self.var_grupo_seguranca, font=("Segoe UI", 10)).pack(
            side="left", fill="x", expand=True, padx=(0, 10)
        )
        ttk.Button(
            linha_acl,
            text="🔒 Adicionar e Desabilitar Herança",
            style="Warning.TButton",
            command=lambda: self._rodar_em_thread(self._acao_seguranca_pasta),
        ).pack(side="right")

        tk.Label(
            card_acl,
            text="Exemplos aceitos:  Fortes Tecnologia (autosky.com)..aa49a70   |   Fortes Tecnologia.Conviva Serviç.4a8e904",
            bg="#FFFFFF",
            fg="#64748B",
            font=("Segoe UI", 8),
        ).pack(anchor="w", padx=12, pady=(0, 6))

        # Card 3: Botões de Operação
        card_acoes = ttk.LabelFrame(parent, text=" Execução e Diagnóstico ", style="Card.TLabelframe")
        card_acoes.pack(fill="x", padx=10, pady=(0, 6))

        linha1 = tk.Frame(card_acoes, bg="#FFFFFF")
        linha1.pack(fill="x", padx=12, pady=(8, 4))

        ttk.Button(
            linha1,
            text="▶ ROTINA 100% COMPLETA (Rede + Segurança C:\\Fortes + MKLINK)",
            style="Success.TButton",
            command=lambda: self._rodar_em_thread(self._acao_rotina_completa),
        ).pack(side="left", padx=(0, 8))

        ttk.Button(
            linha1,
            text="⚡ Testar TCP 445",
            style="Primary.TButton",
            command=lambda: self._rodar_em_thread(self._acao_testar_445),
        ).pack(side="left", padx=(0, 8))

        ttk.Button(
            linha1,
            text="💻 Abrir CMD",
            style="Dark.TButton",
            command=self._acao_abrir_cmd,
        ).pack(side="left", padx=(0, 8))

        ttk.Button(
            linha1,
            text="🔄 Atualizar Status",
            style="Primary.TButton",
            command=lambda: self._rodar_em_thread(self._acao_atualizar_status),
        ).pack(side="right")

        linha2 = tk.Frame(card_acoes, bg="#FFFFFF")
        linha2.pack(fill="x", padx=12, pady=(0, 8))

        ttk.Button(
            linha2,
            text="1. Salvar Credenciais (cmdkey)",
            style="Primary.TButton",
            command=lambda: self._rodar_em_thread(self._acao_credenciais),
        ).pack(side="left", padx=(0, 6))

        ttk.Button(
            linha2,
            text="2. Mapear Unidade (net use)",
            style="Primary.TButton",
            command=lambda: self._rodar_em_thread(self._acao_mapear),
        ).pack(side="left", padx=(0, 6))

        ttk.Button(
            linha2,
            text="3. Criar MKLINK em C:\\Fortes",
            style="Warning.TButton",
            command=lambda: self._rodar_em_thread(self._acao_mklink),
        ).pack(side="left", padx=(0, 6))

        ttk.Button(
            linha2,
            text="4. Limpar Unidade e Credenciais",
            style="Danger.TButton",
            command=lambda: self._rodar_em_thread(self._acao_limpar),
        ).pack(side="right")

        # Card 4: Status Detectado
        card_status = ttk.LabelFrame(parent, text=" Status Atual Detectado no Windows ", style="Card.TLabelframe")
        card_status.pack(fill="x", padx=10, pady=(0, 4))
        st_grid = tk.Frame(card_status, bg="#FFFFFF")
        st_grid.pack(fill="x", padx=12, pady=6)

        ttk.Label(st_grid, text="Credenciais:", font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=1)
        ttk.Label(st_grid, textvariable=self.var_st_cred).grid(row=0, column=1, sticky="w", padx=10, pady=1)

        ttk.Label(st_grid, text="Unidade Mapeada:", font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="w", pady=1)
        ttk.Label(st_grid, textvariable=self.var_st_unid).grid(row=1, column=1, sticky="w", padx=10, pady=1)

        ttk.Label(st_grid, text="Links (C:\\Fortes):", font=("Segoe UI", 9, "bold")).grid(row=2, column=0, sticky="w", pady=1)
        ttk.Label(st_grid, textvariable=self.var_st_link).grid(row=2, column=1, sticky="w", padx=10, pady=1)

    def _montar_aba_banco(self, parent):
        aviso = tk.Label(
            parent,
            text="🔒 TRAVA DE SEGURANÇA ATIVA: Execução liberada SOMENTE para bancos AC.fdb (Firebird) ou AC / AC.mdf (MSSQL).",
            bg="#FEF3C7",
            fg="#92400E",
            font=("Segoe UI", 9, "bold"),
            pady=6,
            padx=10,
        )
        aviso.pack(fill="x", padx=10, pady=(8, 4))

        sub_tabs = ttk.Notebook(parent)
        sub_tabs.pack(fill="both", expand=True, padx=10, pady=4)

        tab_fb = ttk.Frame(sub_tabs)
        tab_ms = ttk.Frame(sub_tabs)
        sub_tabs.add(tab_fb, text="  🔥 Firebird (isql — AC.fdb)  ")
        sub_tabs.add(tab_ms, text="  🗄️ SQL Server / MSSQL (sqlcmd — AC / AC.mdf)  ")

        # --- SUB-ABA FIREBIRD ---
        card_fb = ttk.LabelFrame(tab_fb, text=" Conexão Firebird (Auto-Detecção Universal de isql.exe) ", style="Card.TLabelframe")
        card_fb.pack(fill="x", padx=8, pady=8)
        g_fb = tk.Frame(card_fb, bg="#FFFFFF")
        g_fb.pack(fill="x", padx=12, pady=10)
        g_fb.columnconfigure(1, weight=1)

        ttk.Label(g_fb, text="isql.exe Detectado:").grid(row=0, column=0, sticky="w", pady=4, padx=(0, 8))
        self.combo_isql = ttk.Combobox(g_fb, textvariable=self.var_fb_isql, values=self.lista_isql or ["isql.exe"])
        self.combo_isql.grid(row=0, column=1, sticky="ew", pady=4, padx=(0, 6))
        ttk.Button(g_fb, text="Procurar...", style="Dark.TButton", command=self._procurar_isql).grid(row=0, column=2, pady=4)

        ttk.Label(g_fb, text="Conexão / Arquivo AC.fdb:*").grid(row=1, column=0, sticky="w", pady=4, padx=(0, 8))
        ttk.Entry(g_fb, textvariable=self.var_fb_banco).grid(row=1, column=1, sticky="ew", pady=4, padx=(0, 6))
        ttk.Button(g_fb, text="Selecionar AC.fdb", style="Dark.TButton", command=self._procurar_fdb).grid(row=1, column=2, pady=4)

        cred_fb = tk.Frame(g_fb, bg="#FFFFFF")
        cred_fb.grid(row=2, column=1, sticky="w", pady=4)
        ttk.Label(g_fb, text="Usuário / Senha Banco:").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(cred_fb, textvariable=self.var_fb_user, width=18).pack(side="left", padx=(0, 8))
        ttk.Entry(cred_fb, textvariable=self.var_fb_pass, show="*", width=18).pack(side="left")

        btns_fb = tk.Frame(card_fb, bg="#FFFFFF")
        btns_fb.pack(fill="x", padx=12, pady=(4, 12))
        ttk.Button(
            btns_fb,
            text="1. Consultar CFG (%AGENTE%)",
            style="Primary.TButton",
            command=lambda: self._rodar_em_thread(self._acao_fb, "CONSULTAR"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns_fb,
            text="2. Ativar USARAGENTENUVEM = 1",
            style="Success.TButton",
            command=lambda: self._rodar_em_thread(self._acao_fb, "ATIVAR_NUVEM"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns_fb,
            text="3. Limpar AGENTEIDINSTANCIA",
            style="Warning.TButton",
            command=lambda: self._rodar_em_thread(self._acao_fb, "LIMPAR_INSTANCIA"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns_fb,
            text="▶ Seta Nuvem + Limpa Instância (Completo)",
            style="Success.TButton",
            command=lambda: self._rodar_em_thread(self._acao_fb, "COMPLETO"),
        ).pack(side="right")

        # --- SUB-ABA MSSQL ---
        card_ms = ttk.LabelFrame(tab_ms, text=" Conexão SQL Server (Somente Banco AC / AC.mdf) ", style="Card.TLabelframe")
        card_ms.pack(fill="x", padx=8, pady=8)
        g_ms = tk.Frame(card_ms, bg="#FFFFFF")
        g_ms.pack(fill="x", padx=12, pady=10)
        g_ms.columnconfigure(1, weight=1)

        ttk.Label(g_ms, text="Servidor\\Instância MSSQL:*").grid(row=0, column=0, sticky="w", pady=4, padx=(0, 8))
        ttk.Entry(g_ms, textvariable=self.var_ms_servidor).grid(row=0, column=1, sticky="ew", pady=4, padx=(0, 6))
        ttk.Button(g_ms, text="Usar IP da Aba 1", style="Dark.TButton", command=self._copiar_ip_para_mssql).grid(row=0, column=2, pady=4)

        ttk.Label(g_ms, text="Banco (AC ou caminho AC.mdf):*").grid(row=1, column=0, sticky="w", pady=4, padx=(0, 8))
        ttk.Entry(g_ms, textvariable=self.var_ms_banco).grid(row=1, column=1, sticky="ew", pady=4, padx=(0, 6))
        ttk.Button(g_ms, text="Selecionar AC.mdf", style="Dark.TButton", command=self._procurar_mdf).grid(row=1, column=2, pady=4)

        cred_ms = tk.Frame(g_ms, bg="#FFFFFF")
        cred_ms.grid(row=2, column=1, columnspan=2, sticky="w", pady=4)
        ttk.Label(g_ms, text="Autenticação SQL:").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(cred_ms, textvariable=self.var_ms_user, width=16).pack(side="left", padx=(0, 6))
        ttk.Entry(cred_ms, textvariable=self.var_ms_pass, show="*", width=16).pack(side="left", padx=(0, 12))
        tk.Checkbutton(
            cred_ms,
            text="Usar Autenticação do Windows (-E)",
            variable=self.var_ms_win_auth,
            bg="#FFFFFF",
        ).pack(side="left")

        btns_ms = tk.Frame(card_ms, bg="#FFFFFF")
        btns_ms.pack(fill="x", padx=12, pady=(4, 12))
        ttk.Button(
            btns_ms,
            text="1. Consultar CFG (%AGENTE%)",
            style="Primary.TButton",
            command=lambda: self._rodar_em_thread(self._acao_mssql, "CONSULTAR"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns_ms,
            text="2. Inserir/Setar USARAGENTENUVEM = 1",
            style="Success.TButton",
            command=lambda: self._rodar_em_thread(self._acao_mssql, "ATIVAR_NUVEM"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns_ms,
            text="3. Limpar AGENTEIDINSTANCIA",
            style="Warning.TButton",
            command=lambda: self._rodar_em_thread(self._acao_mssql, "LIMPAR_INSTANCIA"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns_ms,
            text="▶ Seta Nuvem + Limpa Instância (Completo)",
            style="Success.TButton",
            command=lambda: self._rodar_em_thread(self._acao_mssql, "COMPLETO"),
        ).pack(side="right")

    # ------------------------------------------------------------------
    # Utilitários Internos e Threading
    # ------------------------------------------------------------------
    def _escrever_console(self, texto: str):
        def _append():
            self.txt_console.insert("end", texto + "\n")
            self.txt_console.see("end")
        self.after(0, _append)

    def _limpar_console(self):
        self.txt_console.delete("1.0", "end")

    def _rodar_em_thread(self, funcao, *args):
        threading.Thread(target=funcao, args=args, daemon=True).start()

    def _obter_alvos_rede(self) -> list[str]:
        principal = self.var_ip_principal.get().strip().lstrip("\\")
        extras_raw = self.var_ip_extra.get().strip()
        alvos = [principal] if principal else []
        for item in extras_raw.split(","):
            limpo = item.strip().lstrip("\\")
            if limpo and limpo not in alvos:
                alvos.append(limpo)
        return alvos

    def _validar_campos_rede(self, exigir_senha: bool = True) -> bool:
        if not self.var_ip_principal.get().strip():
            self.after(0, lambda: messagebox.showwarning("Campo Obrigatório", "Informe o IP ou Hostname Principal."))
            return False
        if exigir_senha and (not self.var_usuario_rede.get().strip() or not self.var_senha_rede.get().strip()):
            self.after(0, lambda: messagebox.showwarning("Credenciais Incompletas", "Informe o Usuário e a Senha de Rede."))
            return False
        return True

    # ------------------------------------------------------------------
    # Seletores de Arquivos (Banco AC)
    # ------------------------------------------------------------------
    def _procurar_isql(self):
        arq = filedialog.askopenfilename(title="Localizar isql.exe", filetypes=[("isql.exe", "isql.exe")])
        if arq:
            self.var_fb_isql.set(arq)

    def _procurar_fdb(self):
        arq = filedialog.askopenfilename(
            title="Selecionar AC.fdb",
            filetypes=[("Banco Firebird AC", "AC.fdb"), ("Arquivos FDB", "*.fdb")],
        )
        if arq:
            ip = self.var_ip_principal.get().strip() or "localhost"
            self.var_fb_banco.set(f"{ip}/3050:{arq}")

    def _procurar_mdf(self):
        arq = filedialog.askopenfilename(
            title="Selecionar AC.mdf",
            filetypes=[("Banco MSSQL AC", "AC.mdf"), ("Arquivos MDF", "*.mdf")],
        )
        if arq:
            self.var_ms_banco.set(arq)

    def _copiar_ip_para_mssql(self):
        ip = self.var_ip_principal.get().strip()
        if ip:
            self.var_ms_servidor.set(ip)

    # ------------------------------------------------------------------
    # Ações de Rede, Segurança NTFS e MKLINK
    # ------------------------------------------------------------------
    def _acao_seguranca_pasta(self):
        grupo = self.var_grupo_seguranca.get().strip()
        if not grupo:
            self.after(
                0,
                lambda: messagebox.showwarning(
                    "Grupo de Segurança",
                    "Informe o Grupo de Segurança para aplicar na pasta C:\\Fortes.",
                ),
            )
            return
        self._escrever_console(f"\n>>> Configurando Segurança NTFS e Herança em C:\\Fortes para '{grupo}'...")
        ok, msg = aplicar_seguranca_pasta_fortes(grupo, ambiente=self.var_ambiente.get())
        self._escrever_console(msg)
        if not ok:
            self.after(0, lambda: messagebox.showerror("Erro de Permissão NTFS", msg))

    def _acao_atualizar_status(self):
        alvos = self._obter_alvos_rede()
        letra = self.var_letra.get()
        links = SISTEMAS_MKLINK[self.var_sistema.get()]
        st = verificar_status_ambiente(alvos, letra, links)

        resumo_cred = " | ".join(
            f"{ip}: {'SALVA' if ok else 'AUSENTE'}" for ip, ok in st["credenciais"].items()
        ) or "Nenhum IP informado"
        resumo_unid = f"CONECTADA ({st['unidade_detalhe']})" if st["unidade_ok"] else "DESCONECTADA"
        resumo_link = " | ".join(f"{Path(loc).name}: {estado}" for loc, estado, _ in st["links"])

        self.after(0, lambda: self.var_st_cred.set(resumo_cred))
        self.after(0, lambda: self.var_st_unid.set(resumo_unid))
        self.after(0, lambda: self.var_st_link.set(resumo_link))
        self._escrever_console("[STATUS] Indicadores atualizados.")

    def _acao_credenciais(self):
        if not self._validar_campos_rede(exigir_senha=True):
            return
        self._escrever_console("\n>>> Salvando credenciais no Windows (cmdkey)...")
        for m in adicionar_credenciais(
            self._obter_alvos_rede(),
            self.var_usuario_rede.get().strip(),
            self.var_senha_rede.get().strip(),
        ):
            self._escrever_console("  " + m)
        self._acao_atualizar_status()

    def _acao_mapear(self):
        if not self._validar_campos_rede(exigir_senha=False):
            return
        srv = self.var_ip_principal.get().strip().lstrip("\\")
        comp = self.var_compartilhamento.get().strip().strip("\\")
        letra = self.var_letra.get()
        self._escrever_console(f"\n>>> Mapeando {letra} em \\\\{srv}\\{comp}...")
        _, msg = mapear_unidade(srv, comp, letra)
        self._escrever_console("  " + msg)
        self._acao_atualizar_status()

    def _acao_limpar(self):
        self._escrever_console("\n>>> Limpando unidade mapeada e credenciais...")
        for m in limpar_unidade_e_credenciais(self._obter_alvos_rede(), self.var_letra.get()):
            self._escrever_console("  " + m)
        self._acao_atualizar_status()

    def _acao_mklink(self):
        if not self._validar_campos_rede(exigir_senha=False):
            return
        srv = self.var_ip_principal.get().strip().lstrip("\\")
        sistema = self.var_sistema.get()
        self._escrever_console(f"\n>>> Criando MKLINK para o sistema {sistema} em C:\\Fortes...")
        for m in criar_links_simbolicos(srv, SISTEMAS_MKLINK[sistema]):
            self._escrever_console("  " + m)
        self._acao_atualizar_status()

    def _acao_rotina_completa(self):
        if not self._validar_campos_rede(exigir_senha=True):
            return
        srv = self.var_ip_principal.get().strip().lstrip("\\")
        sistema = self.var_sistema.get()
        grupo = self.var_grupo_seguranca.get().strip()

        self._escrever_console(
            f"\n================ INICIANDO ROTINA COMPLETA ({self.var_ambiente.get()} | {srv} | {sistema}) ================"
        )
        self._acao_limpar()
        self._acao_credenciais()
        self._acao_mapear()

        # Se o operador preencheu o Grupo de Segurança, já aplica em C:\Fortes antes do MKLINK!
        if grupo:
            self._acao_seguranca_pasta()
        else:
            self._escrever_console(
                "\n[INFO] Campo 'Grupo de Segurança' vazio — etapa de ACL em C:\\Fortes ignorada."
            )

        self._acao_mklink()
        self._escrever_console("================ ROTINA COMPLETA FINALIZADA ================\n")

    def _acao_testar_445(self):
        if not self._validar_campos_rede(exigir_senha=False):
            return
        srv = self.var_ip_principal.get().strip().lstrip("\\")
        self._escrever_console(f"\n>>> Testando porta TCP 445 em '{srv}' via Test-NetConnection...")
        ok, saida = testar_porta_tcp_445(srv, 445)
        resumo = "SUCESSO (Porta 445 Aberta)" if ok else "FALHA (Porta 445 Bloqueada / Inacessível)"
        self._escrever_console(f"Resultado: {resumo}\n{saida}\n")

    def _acao_abrir_cmd(self):
        srv = self.var_ip_principal.get().strip().lstrip("\\") or "LOCALHOST"
        self._escrever_console(abrir_cmd_maquina(srv, self.var_letra.get()))

    # ------------------------------------------------------------------
    # Ações de Banco de Dados (Firebird e MSSQL)
    # ------------------------------------------------------------------
    def _acao_fb(self, acao: str):
        self._escrever_console(f"\n>>> Executando [{acao}] no Firebird via isql...")
        ok, msg = executar_sql_firebird(
            self.var_fb_isql.get().strip(),
            self.var_fb_banco.get().strip(),
            self.var_fb_user.get().strip(),
            self.var_fb_pass.get().strip(),
            acao,
        )
        self._escrever_console(msg)
        if not ok and "BLOQUEADO" in msg:
            self.after(0, lambda: messagebox.showerror("Trava de Segurança AC", msg))

    def _acao_mssql(self, acao: str):
        self._escrever_console(f"\n>>> Executando [{acao}] no SQL Server via sqlcmd...")
        ok, msg = executar_sql_mssql(
            self.var_ms_servidor.get().strip(),
            self.var_ms_banco.get().strip(),
            self.var_ms_win_auth.get(),
            self.var_ms_user.get().strip(),
            self.var_ms_pass.get().strip(),
            acao,
        )
        self._escrever_console(msg)
        if not ok and "BLOQUEADO" in msg:
            self.after(0, lambda: messagebox.showerror("Trava de Segurança AC", msg))