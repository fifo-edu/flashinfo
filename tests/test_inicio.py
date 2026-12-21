import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app  # noqa: E402


def test_pagina_inicial_mostra_logo():
    resposta = app.test_client().get("/")
    assert resposta.status_code == 200
    assert b"logo-envios-flash.png" in resposta.data
    assert b"style.css" in resposta.data


def test_arquivos_visuais_existem():
    cliente = app.test_client()
    for arquivo in ("style.css", "img/logo-envios-flash.png", "img/logo-envios-flash-icone.png"):
        assert cliente.get(f"/static/{arquivo}").status_code == 200
