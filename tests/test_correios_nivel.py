"""Nível do contrato dos Correios escolhido na tela de Integrações."""
import base64
import json

from test_seguranca import SENHA, app_mod, banco, entrar  # noqa: F401


def test_nivel_escolhido_e_mantido_no_teste(app_mod, banco, monkeypatch):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    dados = {"acao": "salvar_correios", "correios_modo": "api", "correios_usuario": "1", "correios_cartao": "2",
             "correios_nivel_contrato": "Platinum", "senha_master": SENHA}
    assert cliente.post("/integracoes", data=dados).status_code == 302
    assert app_mod.settings()["correios_nivel_contrato"] == "Platinum"
    assert 'value="Platinum" checked' in cliente.get("/integracoes").get_data(as_text=True)
    # token sem o nivel: o teste de autenticacao nao apaga o nivel escolhido
    monkeypatch.setattr(app_mod, "token_correios", lambda: "a.e30.c")
    monkeypatch.setattr(app_mod, "sincronizar_servicos_adicionais", lambda: 0)
    cliente.post("/integracoes", data={**dados, "acao": "testar_correios"})
    assert app_mod.settings()["correios_nivel_contrato"] == "Platinum"


def token_com_nivel(nivel):
    corpo = base64.urlsafe_b64encode(json.dumps({"nivelContrato": nivel}).encode()).decode().rstrip("=")
    return f"a.{corpo}.c"


def test_tela_mostra_todos_os_niveis(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    html = cliente.get("/integracoes").get_data(as_text=True)
    assert "Escolher nível" in html
    for _, niveis in app_mod.NIVEIS_CONTRATO_CORREIOS:
        for nivel in niveis:
            assert f'value="{nivel}"' in html


def test_escolha_manual_vale_sobre_a_api(app_mod, banco, monkeypatch):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    monkeypatch.setattr(app_mod, "token_correios", lambda: token_com_nivel("Ouro 1"))
    monkeypatch.setattr(app_mod, "sincronizar_servicos_adicionais", lambda: 0)
    dados = {"acao": "testar_correios", "senha_master": SENHA}
    cliente.post("/integracoes", data={**dados, "correios_nivel_contrato": "Infinite 2"})
    assert app_mod.settings()["correios_nivel_contrato"] == "Infinite 2"
    # no automatico, a tela mostra o nivel informado pela API
    cliente.post("/integracoes", data={**dados, "correios_nivel_contrato": ""})
    html = cliente.get("/integracoes").get_data(as_text=True)
    assert "<strong>Ouro 1</strong> (informado pela API)" in html


def test_nivel_salvo_fora_da_lista_nao_se_perde(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    cliente.post("/integracoes", data={"acao": "salvar_correios", "senha_master": SENHA,
                                       "correios_nivel_contrato": "Especial"})
    assert 'value="Especial" checked' in cliente.get("/integracoes").get_data(as_text=True)
