"""Tela de entrada: logins já usados neste navegador, com o mais usado no topo."""
import re

from test_seguranca import SENHA, app_mod, banco, entrar  # noqa: F401


def oferecidos(cliente):
    html = cliente.get("/login").get_data(as_text=True)
    return re.findall(r'data-login="([^"]*)"', html), re.search(r'name="login" value="([^"]*)" required', html).group(1)


def test_navegador_novo_nao_ve_logins_do_sistema(app_mod, banco):
    entrar(app_mod.app.test_client(), "adm@enviosflash")
    html = app_mod.app.test_client().get("/login").get_data(as_text=True)
    assert "@enviosflash" not in html
    assert oferecidos(app_mod.app.test_client()) == ([], "")


def test_mais_usado_fica_no_topo_e_ja_vem_preenchido(app_mod, banco):
    cliente = app_mod.app.test_client()
    for login in ("adm@enviosflash", "op1@enviosflash", "op1@enviosflash", "exp@enviosflash"):
        entrar(cliente, login)
    assert oferecidos(cliente) == (["op1@enviosflash", "exp@enviosflash", "adm@enviosflash"], "op1@enviosflash")


def test_senha_errada_nao_entra_na_lista_e_mantem_o_login_digitado(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "adm@enviosflash")
    cliente.get("/login")
    html = cliente.post("/login", data={"login": "op1@enviosflash", "senha": "errada"}).get_data(as_text=True)
    assert 'name="login" value="op1@enviosflash"' in html
    assert oferecidos(cliente)[0] == ["adm@enviosflash"]


def test_remover_login_da_lista(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "adm@enviosflash")
    entrar(cliente, "op1@enviosflash")
    cliente.get("/login")
    resposta = cliente.post("/login/esquecer?next=/historico", data={"login": "op1@enviosflash"})
    assert resposta.headers["Location"] == "/login?next=/historico"
    assert oferecidos(cliente)[0] == ["adm@enviosflash"]
    cliente.post("/login/esquecer", data={"login": "adm@enviosflash"})
    assert oferecidos(cliente) == ([], "")
    entrar(cliente, "op1@enviosflash")


def test_cookie_nao_guarda_senha_e_recusa_adulteracao(app_mod, banco):
    cliente = app_mod.app.test_client()
    resposta = entrar(cliente, "adm@enviosflash")
    cookie = next(c for c in resposta.headers.getlist("Set-Cookie") if c.startswith("logins_usados="))
    assert "HttpOnly" in cookie and "Path=/login" in cookie
    valor = cookie.split("=", 1)[1].split(";")[0]
    assert app_mod._assinador_logins().loads(valor) == [["adm@enviosflash", 1]]
    assert SENHA not in cookie
    cliente.set_cookie("logins_usados", valor[:-3] + "xyz", path="/login")
    assert oferecidos(cliente) == ([], "")
