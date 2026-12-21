"""Nível do contrato dos Correios escolhido na tela de Integrações."""
from test_seguranca import SENHA, app_mod, banco, entrar  # noqa: F401


def test_nivel_escolhido_e_mantido_no_teste(app_mod, banco, monkeypatch):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    dados = {"acao": "salvar_correios", "correios_modo": "api", "correios_usuario": "1", "correios_cartao": "2",
             "correios_nivel_contrato": "Platinum", "senha_master": SENHA}
    assert cliente.post("/integracoes", data=dados).status_code == 302
    assert app_mod.settings()["correios_nivel_contrato"] == "Platinum"
    assert 'value="Platinum" selected' in cliente.get("/integracoes").get_data(as_text=True)
    # token sem o nivel: o teste de autenticacao nao apaga o nivel escolhido
    monkeypatch.setattr(app_mod, "token_correios", lambda: "a.e30.c")
    monkeypatch.setattr(app_mod, "sincronizar_servicos_adicionais", lambda: 0)
    cliente.post("/integracoes", data={**dados, "acao": "testar_correios"})
    assert app_mod.settings()["correios_nivel_contrato"] == "Platinum"
