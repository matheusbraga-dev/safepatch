"""Utilitários puros de internacionalização (i18n) para suporte PT-BR / EN-US no SafePatch."""

from typing import Dict, Optional

IDIOMAS_SUPORTADOS = ("pt-BR", "en-US")

_ALIAS_IDIOMAS: Dict[str, str] = {
    "pt": "pt-BR",
    "pt-br": "pt-BR",
    "pt_br": "pt-BR",
    "pt-pt": "pt-BR",
    "en": "en-US",
    "en-us": "en-US",
    "en_us": "en-US",
    "en-gb": "en-US",
}

_MENSAGENS: Dict[str, Dict[str, str]] = {
    "pt-BR": {
        "perfil_lista_vazia": "Nenhum perfil SSH salvo em {caminho}.",
        "perfil_salvo": "Perfil SSH '{nome}' salvo com segurança em {caminho}.",
        "perfil_dica_senha": "Dica: ao conectar pela CLI, informe --pedir-senha ou --senha-ssh (ou use chave SSH).",
        "perfil_removido": "Perfil SSH '{nome}' removido.",
        "perfil_nao_encontrado": "Perfil SSH '{nome}' não encontrado.",
        "perfil_cabecalho": "Perfis SSH salvos ({total}):",
        "perfil_erro": "[ERRO] {detalhe}",
        "prompt_senha_ssh": "Senha SSH do servidor: ",
        "erro_leitura_senha": "Leitura da senha SSH cancelada.",
    },
    "en-US": {
        "perfil_lista_vazia": "No SSH profiles saved in {caminho}.",
        "perfil_salvo": "SSH profile '{nome}' securely saved to {caminho}.",
        "perfil_dica_senha": "Tip: when connecting from CLI, pass --ask-password or --ssh-password (or configure an SSH key).",
        "perfil_removido": "SSH profile '{nome}' removed.",
        "perfil_nao_encontrado": "SSH profile '{nome}' not found.",
        "perfil_cabecalho": "Saved SSH profiles ({total}):",
        "perfil_erro": "[ERROR] {detalhe}",
        "prompt_senha_ssh": "SSH server password: ",
        "erro_leitura_senha": "SSH password input cancelled.",
    },
}


def normalizar_idioma(idioma: Optional[str], *, estrito: bool = False) -> str:
    """Normaliza código de idioma para 'pt-BR' ou 'en-US'."""
    if idioma is None:
        return "pt-BR"
    limpo = str(idioma).strip().lower()
    if not limpo:
        return "pt-BR"
    if limpo in _ALIAS_IDIOMAS:
        return _ALIAS_IDIOMAS[limpo]
    if estrito:
        raise ValueError(f"Idioma não suportado: '{idioma}'. Use pt-BR ou en-US.")
    return "pt-BR"


def idioma_curto_ui(idioma: Optional[str]) -> str:
    """Retorna o identificador curto esperado pela Web UI ('pt' ou 'en')."""
    return "en" if normalizar_idioma(idioma) == "en-US" else "pt"


def traduzir(chave: str, idioma: Optional[str] = "pt-BR", **params: object) -> str:
    """Retorna mensagem localizada formatada de forma segura."""
    norm = normalizar_idioma(idioma)
    catalogo = _MENSAGENS.get(norm, _MENSAGENS["pt-BR"])
    template = catalogo.get(chave) or _MENSAGENS["pt-BR"].get(chave) or chave
    if not params:
        return template
    try:
        return template.format(**params)
    except (KeyError, ValueError):
        return template
