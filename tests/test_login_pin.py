"""Acessos salvos no navegador com PIN na tela de login."""
from test_seguranca import SENHA, app_mod, banco  # noqa: F401


def salvar(cliente, login, pin="1234"):
    r = cliente.post("/login", data={"login": login, "senha": SENHA, "salvar_pin": "1", "pin": pin, "pin_confirmacao": pin})
    assert r.status_code == 302, r.data[:300]
    cliente.get("/login")  # sai da sessao, o cookie do aparelho continua


def ids_salvos(mod):
    conn = mod.db()
    linhas = conn.execute("SELECT id, usuario_id, usos FROM acessos_salvos ORDER BY id").fetchall()
    conn.close()
    return linhas


def test_salva_e_entra_com_pin(app_mod, banco):
    c = app_mod.app.test_client()
    salvar(c, "op1@enviosflash")
    pagina = c.get("/login").data.decode()
    assert "op1@enviosflash" in pagina and "Acessos salvos" in pagina
    acesso = ids_salvos(app_mod)[0]["id"]
    r = c.post("/login/pin", data={"acesso_id": acesso, "pin": "1234"})
    assert r.status_code == 302
    assert c.get("/").status_code == 200


def test_outro_navegador_nao_ve_nem_usa(app_mod, banco):
    c = app_mod.app.test_client()
    salvar(c, "op1@enviosflash")
    outro = app_mod.app.test_client()
    assert "op1@enviosflash" not in outro.get("/login").data.decode()
    acesso = ids_salvos(app_mod)[0]["id"]
    assert outro.post("/login/pin", data={"acesso_id": acesso, "pin": "1234"}).status_code == 400


def test_mais_usados_no_topo(app_mod, banco):
    c = app_mod.app.test_client()
    salvar(c, "op1@enviosflash")
    salvar(c, "adm@enviosflash")
    acessos = {r["usuario_id"]: r["id"] for r in ids_salvos(app_mod)}
    for _ in range(2):
        assert c.post("/login/pin", data={"acesso_id": acessos[banco["adm"]], "pin": "1234"}).status_code == 302
        c.get("/login")
    pagina = c.get("/login").data.decode()
    assert pagina.index("adm@enviosflash") < pagina.index("op1@enviosflash")


def test_pin_errado_cinco_vezes_remove(app_mod, banco):
    c = app_mod.app.test_client()
    salvar(c, "op1@enviosflash")
    acesso = ids_salvos(app_mod)[0]["id"]
    for _ in range(4):
        assert c.post("/login/pin", data={"acesso_id": acesso, "pin": "0000"}).status_code == 401
    app_mod._failed_logins.clear()
    assert c.post("/login/pin", data={"acesso_id": acesso, "pin": "0000"}).status_code == 401
    assert ids_salvos(app_mod) == []


def test_troca_de_senha_invalida_pin(app_mod, banco):
    c = app_mod.app.test_client()
    salvar(c, "op1@enviosflash")
    conn = app_mod.db()
    conn.execute("UPDATE usuarios SET senha_hash=? WHERE id=?", (app_mod.generate_password_hash("outra-senha-9"), banco["op1"]))
    conn.commit(); conn.close()
    assert "op1@enviosflash" not in c.get("/login").data.decode()
    acesso = ids_salvos(app_mod)[0]["id"]
    assert c.post("/login/pin", data={"acesso_id": acesso, "pin": "1234"}).status_code == 400


def test_pin_invalido_nao_salva(app_mod, banco):
    c = app_mod.app.test_client()
    r = c.post("/login", data={"login": "op1@enviosflash", "senha": SENHA, "salvar_pin": "1", "pin": "12", "pin_confirmacao": "12"})
    assert r.status_code == 400 and ids_salvos(app_mod) == []


def test_remover_acesso(app_mod, banco):
    c = app_mod.app.test_client()
    salvar(c, "op1@enviosflash")
    acesso = ids_salvos(app_mod)[0]["id"]
    assert c.post("/login/esquecer", data={"acesso_id": acesso}).status_code == 302
    assert ids_salvos(app_mod) == []
