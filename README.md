# VIGGEN — Migrador de Ambiente Micro -> Scaling (Automação Fortes)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Plataforma-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![GUI](https://img.shields.io/badge/Interface-Tkinter%20%28ttk%29-2563EB?style=for-the-badge)
![Privilege](https://img.shields.io/badge/Permiss%C3%A3o-Administrador%20%28UAC%29-DC2626?style=for-the-badge)

Ferramenta administrativa com interface gráfica moderna em **Tkinter** desenvolvida para automatizar e padronizar a preparação de máquinas template e migração de ambientes **Micro -> Scaling** no ecossistema **Fortes Tecnologia** (ambientes **AutoSky** e domínio **fortes.local**).

---

## Principais Funcionalidades

### 1. Rede, Permissões NTFS & Links Simbólicos
* **Adaptação Inteligente de Ambiente:** Alternância rápida entre **AutoSky** (sugestão automática `SERVIDOR\Parceiro`) e domínio **fortes.local** (`fortes\USUARIO`).
* **Cofre de Credenciais (`cmdkey`):** Registro e limpeza automatizada de credenciais do Windows para o servidor principal e IPs secundários (ex: servidor dedicado de banco de dados).
* **Mapeamento Persistente (`net use`):** Conexão e remoção rápida da unidade de rede padrão (`F:`, `G:`, `H:` ou `Z:`).
* **Segurança NTFS Automatizada (`icacls`):** Aplicação de **Controle Total** recursivo (`(OI)(CI)F` — *Esta pasta, subpastas e arquivos*) para grupos do Active Directory / AutoSky em `C:\Fortes`, com desativação de herança e conversão segura das permissões explícitas (`/inheritance:d`).
* **Links Simbólicos (`mklink /D`):** Criação automatizada de diretórios simbólicos em `C:\Fortes` apontando para o servidor remoto nos sistemas:
  * **AC:** `C:\Fortes\AC\Usuarios`
  * **Patrio:** `C:\Fortes\Patrio\Usuarios`
  * **Ponto:** `C:\Fortes\Ponto\Usuarios` e `C:\Fortes\Ponto\config`
* **Diagnóstico e Operação:**
  * Teste de conectividade SMB na porta **TCP 445** via PowerShell (`Test-NetConnection`).
  * Abertura de terminal **CMD interativo** já posicionado no diretório mapeado.
  * Execução assíncrona (`threading`) para manter a interface responsiva durante comandos de rede.

### 2. Banco de Dados — Configuração do Agente Nuvem (`AC`)
* **Trava Rígida de Segurança:** Validação estrita que bloqueia qualquer tentativa de execução SQL em arquivos ou bancos diferentes de **`AC.fdb`** (Firebird) ou **`AC` / `AC.mdf`** (SQL Server).
* **Firebird (`isql.exe`):**
  * Detecção automática do `isql.exe` via Serviços do Windows, Registro (`32-bits` e `64-bits`), diretórios locais, pasta portátil (`tools/firebird`), unidades de rede e `PATH`.
  * Conversão automática de caminhos selecionados na rede (`F:\...` ou `\\SERVIDOR\...`) para o padrão TCP exigido pelo serviço Firebird (`IP/3050:C:\Fortes\...`).
* **SQL Server / MSSQL (`sqlcmd.exe`):**
  * Suporte a autenticação SQL (`sa` / usuário) e Autenticação Integrada do Windows (`-E`).
* **Rotinas SQL Automatizadas (1 Clique):**
  * Consulta de parâmetros `CFG` (`LIKE '%AGENTE%'`).
  * Ativação do parâmetro `USARAGENTENUVEM = 1` (com tratamento contra duplicidade de chave).
  * Limpeza de instância em `AGENTEIDINSTANCIA`.

---

## Estrutura do Projeto

```text
AutomacaoFortesGUI/
├── assets/
│   └── saab.ico            # Ícone oficial da aplicação, barra de tarefas e cabeçalho
├── core/
│   ├── __init__.py         # Inicializador e versão do pacote
│   ├── logger_config.py    # Auditoria em log, mascaramento de senhas e subprocessos
│   ├── network_ops.py      # Operações cmdkey, net use, icacls, mklink, TCP 445 e CMD
│   ├── database_ops.py     # Auto-detecção Firebird, trava AC e execução isql / sqlcmd
│   └── gui_app.py          # Interface gráfica Tkinter (ttk) com execução em Threads
├── tools/                  # (Opcional) Pasta para cliente Firebird portátil (isql.exe + fbclient.dll)
├── main.py                 # Ponto de entrada: elevação UAC Admin, High-DPI e AppUserModelID
└── README.md               # Documentação do repositório
