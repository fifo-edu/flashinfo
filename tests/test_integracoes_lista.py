"""Lista de Integrações: escolher uma e preencher só os dados dela."""
import re

from test_seguranca import SENHA, app_mod, banco, entrar  # noqa: F401


def test_toda_opcao_da_lista_tem_seus_campos(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    cliente.post("/integracoes", data={"nome": "Hub Próprio", "tipo": "Outro tipo", "senha_master": SENHA})
    html = cliente.get("/integracoes").get_data(as_text=True)
    lista = html.split('id="escolher-integracao"')[1].split("</select>")[0]
    opcoes = [v for v in re.findall(r'<option value="([^"]*)"', lista) if v]
    paineis = re.findall(r'data-integracao="([^"]*)" hidden', html)
    conn = app_mod.db()
    nomes = {r["nome"] for r in conn.execute("SELECT nome FROM integracoes")}
    conn.close()
    assert len(opcoes) == len(set(opcoes))
    assert {o.replace("&amp;", "&") for o in opcoes} == nomes
    assert set(opcoes) == set(paineis)


def test_dados_salvos_continuam_na_tela(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    conn = app_mod.db()
    jadlog = conn.execute("SELECT id FROM integracoes WHERE nome='Jadlog'").fetchone()["id"]
    conn.close()
    cliente.post("/integracoes", data={"acao": "salvar_transportadora", "integracao_id": jadlog,
                                       "usuario": "conta-jadlog", "segredo": "token-x", "senha_master": SENHA})
    html = cliente.get("/integracoes").get_data(as_text=True)
    assert 'value="conta-jadlog"' in html
    assert "token-x" not in html
