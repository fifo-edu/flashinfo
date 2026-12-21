"""InfinitePay como meio de pagamento do balcão (maquininha, sem API)."""
from test_seguranca import SENHA, app_mod, banco, entrar  # noqa: F401


def test_infinitepay_ativa_e_aparece_nos_meios(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    assert "InfinitePay - PIX" not in app_mod.listar_meios_pagamento()
    resp = cliente.post("/integracoes", data={"acao": "testar_salvar_pagamento", "meio_pagamento": "InfinitePay",
                                              "ativo": "on", "infinitepay_handle": "$minhaloja", "senha_master": SENHA})
    assert resp.status_code == 302
    dados = app_mod.settings()
    assert dados["infinitepay_ativo"] == "1" and dados["infinitepay_teste_status"] == "Válida"
    meios = app_mod.listar_meios_pagamento()
    assert {"InfinitePay - Débito", "InfinitePay - PIX"} <= set(meios) and "InfinitePay - Crédito" not in meios
    pagina = cliente.get("/integracoes").get_data(as_text=True)
    assert "InfiniteTag" in pagina and "minhaloja" in pagina


def test_infinitepay_sem_tag_falha_no_teste(app_mod, banco):
    cliente = app_mod.app.test_client()
    entrar(cliente, "master")
    cliente.post("/integracoes", data={"acao": "testar_salvar_pagamento", "meio_pagamento": "InfinitePay",
                                       "ativo": "on", "infinitepay_handle": "", "senha_master": SENHA})
    assert app_mod.settings()["infinitepay_teste_status"] == "Falhou"


def ativar(app_mod):
    conn = app_mod.db()
    for chave, valor in (("infinitepay_ativo", "1"), ("infinitepay_handle", "minhaloja")):
        conn.execute("INSERT INTO configuracoes(chave,valor) VALUES(?,?) ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor",
                     (chave, valor))
    conn.execute("UPDATE cotacoes SET valor_cliente=25.5")
    conn.commit(); conn.close()


def test_pix_na_tela_gera_qr_e_webhook_confirma(app_mod, banco, monkeypatch):
    ativar(app_mod)
    chamadas = []

    def falso(caminho, corpo):
        chamadas.append((caminho, corpo))
        if caminho == "/links":
            return {"url": "https://checkout.infinitepay.io/minhaloja/abc"}
        return {"success": True, "paid": corpo["transaction_nsu"] == "tx-1", "capture_method": "pix"}
    monkeypatch.setattr(app_mod, "infinitepay_post", falso)
    cid = banco["cotacao_op2"]
    cliente = app_mod.app.test_client()
    entrar(cliente, "op2@enviosflash")
    pagina = cliente.get(f"/infinitepay/pix/{cid}").get_data(as_text=True)
    assert "<svg" in pagina and "Aguardando pagamento" in pagina
    assert chamadas[0][1]["items"][0]["price"] == 2550 and chamadas[0][1]["order_nsu"] == f"LE-{cid}"
    cliente.get(f"/infinitepay/pix/{cid}")
    assert len(chamadas) == 1  # não cria um segundo link
    # aviso falso (não pago no payment_check) não marca como pago
    anon = app_mod.app.test_client()
    anon.post("/infinitepay/webhook", json={"order_nsu": f"LE-{cid}", "transaction_nsu": "x", "invoice_slug": "abc"})
    assert cliente.get(f"/infinitepay/pix/{cid}/status").get_json()["status"] == "Aguardando"
    r = anon.post("/infinitepay/webhook", json={"order_nsu": f"LE-{cid}", "transaction_nsu": "tx-1", "invoice_slug": "abc"})
    assert r.status_code == 200
    assert cliente.get(f"/infinitepay/pix/{cid}/status").get_json()["status"] == "Pago"


def test_pix_confirmacao_manual_e_dono(app_mod, banco, monkeypatch):
    ativar(app_mod)
    monkeypatch.setattr(app_mod, "infinitepay_post", lambda c, b: {"url": "https://checkout.infinitepay.io/x"})
    cid = banco["cotacao_op2"]
    outro = app_mod.app.test_client(); entrar(outro, "op1@enviosflash")
    assert outro.get(f"/infinitepay/pix/{cid}").status_code == 403
    cliente = app_mod.app.test_client(); entrar(cliente, "op2@enviosflash")
    cliente.get(f"/infinitepay/pix/{cid}")
    cliente.post(f"/infinitepay/pix/{cid}", data={"acao": "confirmar"})
    assert "Pagamento recebido" in cliente.get(f"/infinitepay/pix/{cid}").get_data(as_text=True)
