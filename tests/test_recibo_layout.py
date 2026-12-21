"""Recibo do balcão: logo antes do QR Code; nas vendas, postagem, depois produtos, depois o total."""
import os

from test_financeiro import loja  # noqa: F401  (fixture)


def test_ordem_do_recibo(loja):  # noqa: F811
    mod, cliente, _ = loja
    conn = mod.db()
    cur = conn.execute("""INSERT INTO cotacoes(criado_em,cliente,documento,forma_pagamento,cep_origem,cep_destino,servico,
                          peso,comprimento,largura,altura,valor_cliente,rastreio,remetente_nome,destinatario_nome,
                          remetente_rua,remetente_numero,remetente_bairro,remetente_cidade,remetente_uf,
                          destinatario_rua,destinatario_numero,destinatario_bairro,destinatario_cidade,destinatario_uf)
                          VALUES('2026-12-19 10:02:38','LUCATHI COMMERCE LTDA','67147143000100','PIX','13214593','89256732',
                          'PAC',140,22,22,6,30.40,'AP926204822BR','LUCATHI COMMERCE LTDA','Lucathi - Farofa BR',
                          'Rua Mário Leandro Luiz de Faria','419','Mirante de Jundiaí','Jundiaí','SP',
                          'Rua Antonio Forlin','340','Centro','Jaraguá do Sul','SC')""")
    cid = cur.lastrowid
    conn.execute("INSERT INTO cotacao_produtos(cotacao_id,estoque_caixa_id,estoque_id,produto,quantidade,valor_unitario) "
                 "VALUES(?,0,0,'Caixa P',1,8.00)", (cid,))
    conn.execute("INSERT INTO cotacao_produtos(cotacao_id,estoque_caixa_id,estoque_id,produto,quantidade,valor_unitario) "
                 "VALUES(?,0,0,'Envelope plástico',2,2.00)", (cid,))
    conn.commit(); conn.close()
    html = cliente.get(f"/recibo/{cid}").get_data(as_text=True)
    if os.environ.get("RECIBO_HTML"):
        open(os.environ["RECIBO_HTML"], "w", encoding="utf-8").write(html)
    recibo = html[html.index('<main class="receipt">'):]
    assert recibo.index('class="logo"') < recibo.index('class="qr"') < recibo.index('class="barras"')
    assert recibo.index("PAC") < recibo.index("Caixa P") < recibo.index("Envelope plástico") < recibo.index("TOTAL:")
    assert recibo.index("TOTAL:") < recibo.index("Remetente")
    assert "R$ 18,40" in recibo and "R$ 30,40" in recibo


def test_prazo_no_recibo(loja):  # noqa: F811
    """O prazo da API dos Correios sai no recibo junto aos dados da postagem; o da Recepção (status da PPN) não."""
    mod, cliente, _ = loja
    conn = mod.db()
    ids = []
    for prazo, modo in (("5 dia(s) (banco local)", "API Correios"), ("Postado", "Recepção via Correios Atende")):
        cur = conn.execute("""INSERT INTO cotacoes(criado_em,cliente,forma_pagamento,cep_origem,cep_destino,servico,peso,
                              valor_cliente,prazo,modo) VALUES('2026-12-19 10:02:38','CLIENTE','PIX','13214593',
                              '89256732','PAC',140,30.40,?,?)""", (prazo, modo))
        ids.append(cur.lastrowid)
    conn.commit(); conn.close()
    recibo = cliente.get(f"/recibo/{ids[0]}").get_data(as_text=True)
    assert "Prazo........: 5 dia(s)<" in recibo
    assert "Prazo" not in cliente.get(f"/recibo/{ids[1]}").get_data(as_text=True).split('<main class="receipt">')[1]


def test_resultado_mensal_e_anual(loja):  # noqa: F811
    """Resultado mensal (linha por dia) e anual (linha por mês) somam os lançamentos de postagem do Livro Caixa."""
    mod, cliente, _ = loja
    conn = mod.db()
    for quando, cobrado, contrato in (("2026-11-03T10:00:00", 40.0, 25.0), ("2026-12-01T10:00:00", 30.0, 20.0),
                                      ("2026-12-01T11:00:00", 50.0, 30.0), ("2026-12-02T09:00:00", 20.0, 15.0)):
        cid = conn.execute("""INSERT INTO cotacoes(criado_em,cliente,servico,valor_cliente,preco_contrato,custo_produtos)
                              VALUES(?,?,?,?,?,0)""", (quando, "CLIENTE", "PAC", cobrado, contrato)).lastrowid
        mod.lancar_lucro_postagem(conn, conn.execute("SELECT * FROM cotacoes WHERE id=?", (cid,)).fetchone(), quando)
    conn.commit(); conn.close()
    mensal = cliente.get("/resultado?visao=mes&mes=2026-12").get_data(as_text=True)
    assert "01/12/2026" in mensal and "02/12/2026" in mensal and "R$ 35,00" in mensal and "Supervisor" in mensal
    anual = cliente.get("/resultado?visao=ano&ano=2026").get_data(as_text=True)
    assert "Novembro" in anual and "Dezembro" in anual and "R$ 50,00" in anual


def test_simples_intermediacao_fator_r(loja):  # noqa: F811
    """Intermediação de negócios no Simples: Anexo III com Fator R >= 28%, senão Anexo V (alíquota efetiva da LC 123)."""
    mod, cliente, _ = loja
    v = mod.aliquota_simples(400000, 100000)  # Fator R 25% -> Anexo V, faixa 3: (400000*19,5% - 9900)/400000
    assert v["anexo"] == "V" and round(v["efetiva"], 4) == round((400000 * .195 - 9900) / 400000, 4)
    iii = mod.aliquota_simples(400000, 120000)  # Fator R 30% -> Anexo III, faixa 3: 13,5% - 17640
    assert iii["anexo"] == "III" and round(iii["efetiva"], 4) == round((400000 * .135 - 17640) / 400000, 4)
    anual = cliente.get("/resultado?visao=ano&ano=2026").get_data(as_text=True)
    assert "Despesas mensais projetadas" in anual or "Nenhuma postagem" in anual


def _item_ppn(codigo):
    return {"codigoObjeto": codigo, "idPrePostagem": "PR1", "descricaoServico": "PAC", "peso": 300,
            "remetente": {"nome": "Fulano", "documento": "52998224725", "endereco": {"cep": "13214593", "logradouro": "Rua A",
                          "numero": "1", "bairro": "Centro", "cidade": "Jundiaí", "uf": "SP"}},
            "destinatario": {"nome": "Beltrano", "documento": "11144477735", "endereco": {"cep": "01001000", "logradouro": "Rua B",
                             "numero": "2", "bairro": "Sé", "cidade": "São Paulo", "uf": "SP"}}}


def test_recepcao_e_reversa_lancam_no_caixa(loja, monkeypatch):  # noqa: F811
    """Recepção (R$ 4,00) e logística reversa (preço das Configurações, uma vez por autorização) entram no Livro Caixa."""
    mod, cliente, _ = loja
    conn = mod.db()
    for chave, valor in (("preco_recepcao_objeto", "4"), ("preco_logistica_reversa", "6.5")):
        conn.execute("INSERT INTO configuracoes(chave,valor) VALUES(?,?) ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor", (chave, valor))
    conn.commit(); conn.close()
    monkeypatch.setattr(mod, "credenciais_correios_atende", lambda: ("u", "s", "m"))
    monkeypatch.setattr(mod, "consultar_objeto_afaturar", lambda codigo, cep, *a: {"itens": [_item_ppn(codigo)]})
    monkeypatch.setattr(mod, "consultar_reversa_correios", lambda codigo, *a: {
        "valida": True, "limite_operacional": "28/12/2026", "validade_correios": "28/12/2026",
        "dados_ppn": {"itens": [_item_ppn("LR123456789BR")]}})
    r = cliente.post("/recepcao-objetos", data={"codigo": "OB123456789BR", "cep": "01001000", "acao": "receber", "forma_pagamento": "PIX"})
    assert r.status_code == 302
    for _ in range(2):  # reimprimir o comprovante não cobra de novo
        assert "LOGÍSTICA REVERSA" in cliente.post("/logistica-reversa", data={"codigo": "LR123456789BR", "acao": "gerar_recibo"}).get_data(as_text=True)
    conn = mod.db()
    lanc = [tuple(x) for x in conn.execute("SELECT valor, substr(descricao,1,26) FROM livro_caixa WHERE origem='Postagem' ORDER BY id")]
    conn.close()
    assert lanc == [(4.0, "Lucro da recepção TX202612"[:26]), (6.5, "Lucro da logística reversa")] or \
        [v for v, _ in lanc] == [4.0, 6.5]


def test_livro_caixa_tem_totalizadores(loja):  # noqa: F811
    """O Livro Caixa abre com os totalizadores: lançamentos, entradas, saídas e saldo."""
    mod, cliente, _ = loja
    conn = mod.db()
    for origem_id, tipo, valor in ((901, "Entrada", 10.0), (902, "Saída", 3.0)):
        conn.execute("INSERT INTO livro_caixa(criado_em,tipo,origem,origem_id,descricao,valor) VALUES(?,?,?,?,?,?)",
                     ("2026-12-01T10:00:00", tipo, "Teste", origem_id, "teste", valor))
    conn.commit(); conn.close()
    html = cliente.get("/livro-caixa").get_data(as_text=True)
    assert "report-grid" in html and "Entradas" in html and "Saídas" in html
    assert "R$ 10,00" in html and "R$ 3,00" in html and "R$ 7,00" in html


def test_configuracoes_precos_em_moeda(loja):  # noqa: F811
    """Recepção e logística reversa aparecem como moeda: prefixo R$ e duas casas decimais."""
    mod, cliente, _ = loja
    conn = mod.db()
    conn.execute("INSERT INTO configuracoes(chave,valor) VALUES('preco_recepcao_objeto','4') "
                 "ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor")
    conn.commit(); conn.close()
    html = cliente.get("/configuracoes").get_data(as_text=True)
    assert 'name="preco_recepcao_objeto" value="4.00"' in html
    assert 'name="preco_logistica_reversa" value="0.00"' in html
    assert html.count('<span class="input-group-text">R$</span>') >= 2
    # As máscaras de CEP e RG casam por pedaço do nome ("preço_re-cep-ção", "la-rg-ura", "ma-rg-em"): campos numéricos ficam de fora.
    assert 'input[name*="cep"]:not([type="number"])' in html and 'input[name*="rg"]:not([type="number"])' in html
