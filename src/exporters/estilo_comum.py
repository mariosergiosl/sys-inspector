# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/exporters/estilo_comum.py
# DESCRIPTION: CSS comum a todas as telas do servidor e ao relatorio do host
#              (UX-033, 2026-12-04): variaveis de tema, espacamentos e
#              tipografia numa fonte so, e a barra superior de navegacao
#              (nav.si-menu) com a mesma geometria em toda rota: largura total,
#              acima do cabecalho, alinhada a esquerda, altura fixa e presa ao
#              topo ao rolar. A reserva da barra de rolagem fica estavel para a
#              barra nao saltar na horizontal entre telas com e sem rolagem.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

ALTURA_DO_MENU = 34

CSS_VARIAVEIS = (
    ":root{--bg:#121212;--fg:#e0e0e0;--acc:#0078d4;--red:#ff6b6b;--grn:#51cf66;"
    "--yel:#fcc419;--pur:#b180ff;--gry:#777;--drk:#252526;--border:#333;--cyn:#4ec9b0;"
    "--si-fonte:'Segoe UI','Roboto',sans-serif;--si-fonte-mono:Consolas,monospace;"
    "--si-texto:13px;--si-texto-pequeno:12px;--si-texto-mini:10px;"
    "--si-esp-1:4px;--si-esp-2:8px;--si-esp-3:12px;--si-esp-4:16px;"
    "--si-raio:4px;--si-menu-altura:%dpx}" % ALTURA_DO_MENU)

CSS_MENU = (
    "html{scrollbar-gutter:stable}"
    ".si-menu{position:sticky;top:0;z-index:60;box-sizing:border-box;"
    "width:100%%;height:%dpx;margin:0;display:flex;flex-wrap:nowrap;"
    "justify-content:flex-start;align-items:center;gap:4px;overflow-x:auto;"
    "overflow-y:hidden;padding:0 16px;background:#141414;"
    "border-bottom:1px solid #2a2a2a;font-family:'Segoe UI','Roboto',sans-serif;"
    "font-size:12px;text-align:left}"
    ".si-menu .navlink{flex:0 0 auto;color:#4ec9b0;text-decoration:none;"
    "font-size:12px;line-height:18px;border:1px solid transparent;"
    "border-radius:4px;padding:3px 9px;margin:0;white-space:nowrap}"
    ".si-menu .navlink:hover{background:#222;color:#fff}"
    ".si-menu .navlink.atual{background:#222;border-color:#4ec9b0}"
    ".si-menu select{background:#1e1e1e;color:#ddd;border:1px solid #444;"
    "border-radius:4px;font-size:11px;padding:1px 4px}" % ALTURA_DO_MENU)

# Controles de formulario no tema escuro (usados nos filtros das telas).
CSS_FORMULARIOS = (
    "select.si-campo,input.si-campo{background:#1e1e1e;color:#e0e0e0;"
    "border:1px solid #444;border-radius:4px;padding:3px 6px;font-size:12px;"
    "color-scheme:dark}"
    "select.si-campo:focus,input.si-campo:focus{outline:1px solid #4ec9b0;"
    "border-color:#4ec9b0}")

CSS_COMUM = CSS_VARIAVEIS + CSS_MENU + CSS_FORMULARIOS


def estilo():
    """Bloco <style> com o CSS comum."""
    return "<style>%s</style>" % CSS_COMUM


def barra_superior(links_html, rotulo="Telas do servidor"):
    """A barra de navegacao comum, com os links ja montados."""
    return "<nav class='si-menu' aria-label='%s'>%s</nav>" % (rotulo, links_html)
