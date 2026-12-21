"""F5 do balcão: documento (chave da NF-e/NFC-e/cupom consultada na SEFAZ), bateria e adicionais na cotação.

Nada sai para a internet: um transporte falso faz o papel da SEFAZ. Chaves e CNPJs fictícios.
"""
import io

from test_financeiro import loja, pfx_de_teste  # noqa: F401  (fixture)


def chave_com_dv(base43):
    from financeiro.fiscal.sefaz_consulta import digito_verificador
    return base43 + digito_verificador(base43)


NFE_SP = chave_com_dv("3526124455566600019955001000000123100000123")
NFCE_BA = chave_com_dv("2926124455566600019965001000000456100000456")
SAT_SP = chave_com_dv("3526124455566600019959000123456000789123456")


def ret_cons(cstat, motivo="ok"):
    return ('<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body>'
            '<nfeResultMsg xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4">'
            '<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>1</tpAmb>'
            f'<cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><cUF>35</cUF><chNFe>{NFE_SP}</chNFe>'
            '<protNFe versao="4.00"><infProt><nProt>135260000000001</nProt><dhRecbto>2026-12-10T10:00:00-03:00</dhRecbto>'
            f'<cStat>100</cStat></infProt></protNFe></retConsSitNFe></nfeResultMsg></soap:Body></soap:Envelope>').encode()


def test_chave_lida_e_conferida():
    from financeiro.fiscal import sefaz_consulta as C
    d = C.interpretar_chave(NFE_SP)
    assert (d["uf"], d["modelo"], d["numero"], d["serie"], d["emissao"]) == ("SP", "55", "123", "1", "12/2026")
    assert C.url_autorizador(NFE_SP, "producao") == C.URLS["55"]["SP"]
    assert C.url_autorizador(NFCE_BA, "producao") == C.URLS["65"]["SVRS"]   # NFC-e da BA vai à SVRS
    errada = NFE_SP[:-1] + str((int(NFE_SP[-1]) + 1) % 10)
    try:
        C.interpretar_chave(errada)
        assert False
    except C.FiscalServiceError as e:
        assert "dígito" in str(e)
    assert C.interpretar_chave(SAT_SP)["tipo"] == "CF-e SAT"


def test_api_traz_situacao_da_sefaz(loja):  # noqa: F811
    mod, cliente, fin = loja
    # sem certificado: devolve o que a chave diz e avisa
    r = cliente.get(f"/api/documento-fiscal/{NFE_SP}")
    assert r.status_code == 200 and r.json["sefaz"] is None and "certificado" in r.json["aviso"]
    cliente.post("/financeiro/notas-sefaz/certificado",
                 data={"arquivo": (io.BytesIO(pfx_de_teste()), "empresa.pfx"), "senha": "1234"},
                 content_type="multipart/form-data")
    chamadas = []

    def transporte(metodo, url, corpo, cabecalhos, contexto):
        chamadas.append((url, corpo))
        return 200, ret_cons("100", "Autorizado o uso da NF-e")
    fin.DFE_TRANSPORT = transporte
    r = cliente.get(f"/api/documento-fiscal/{NFE_SP}")
    assert r.status_code == 200, r.json
    assert r.json["sefaz"]["autorizada"] and r.json["sefaz"]["protocolo"] == "135260000000001"
    assert "nfe.fazenda.sp.gov.br" in chamadas[0][0] and NFE_SP.encode() in chamadas[0][1]
    fin.DFE_TRANSPORT = lambda *a: (200, ret_cons("101", "Cancelamento de NF-e homologado"))
    assert cliente.get(f"/api/documento-fiscal/{NFE_SP}").json["sefaz"]["situacao"] == "Cancelada"
    # CF-e SAT não tem consulta pela chave
    r = cliente.get(f"/api/documento-fiscal/{SAT_SP}")
    assert r.json["sefaz"] is None and "SAT" in r.json["aviso"]
    assert cliente.get("/api/documento-fiscal/123").status_code == 400


def test_f5_tem_documento_bateria_e_adicionais(loja):  # noqa: F811
    _, cliente, _ = loja
    pagina = cliente.get("/").get_data(as_text=True)
    for campo in ('name="f5_documento"', 'name="f5_chave"', 'name="f5_bateria"', 'name="f5_adicionais"', 'id="f5-itens"'):
        assert campo in pagina


def test_cotacao_soma_adicionais_dos_correios(loja, monkeypatch):  # noqa: F811
    mod, cliente, _ = loja
    conn = mod.db()
    conn.execute("UPDATE integracoes SET status='Inativa' WHERE nome<>'Correios'")
    conn.execute("UPDATE integracoes SET status='Ativa' WHERE nome='Correios'")
    conn.commit(); conn.close()
    monkeypatch.setattr(mod, "tarifa_vista", lambda *a, **k: 20.0)
    monkeypatch.setattr(mod, "prazo_entrega", lambda *a, **k: "3 dias úteis")
    monkeypatch.setattr(mod, "preco_correios_api", lambda *a, **k: 15.0)
    monkeypatch.setattr(mod, "calcular_adicionais_a_vista", lambda servico, codigos, vd: (8.10 if "001" in codigos else 0.0, 0.0, []))
    base = {"cep_origem": "01001-000", "cep_destino": "20040-002", "peso": 500, "comprimento": 20, "largura": 15, "altura": 10}
    sem = cliente.post("/api/cotacoes-transportadoras", json=base).json
    com = cliente.post("/api/cotacoes-transportadoras", json={**base, "servicos_adicionais": ["001"], "possui_bateria": "Sim"}).json
    assert sem["opcoes"] and all(o["valor_adicionais"] == 0 for o in sem["opcoes"])
    assert all(o["valor_adicionais"] == 8.10 and o["preco"] == 20.0 for o in com["opcoes"])
