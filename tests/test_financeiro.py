"""Financeiro no menu ADMINISTRATIVO: Notas Sefaz, Contas a Pagar/Receber e Fluxo de Caixa.

Nada sai para a internet: um transporte falso faz o papel da SEFAZ. Os CNPJs e notas são fictícios.
Rodar com:  python -m pytest tests/
"""
import base64
import gzip
import importlib
import os
import sys
from datetime import date, datetime, timedelta, timezone

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

SENHA = "senha-de-teste-123"
EMPRESA = "11222333000181"
FORNECEDOR = "44555666000199"
CHAVE = "35261244555666000199550010000001231000001234"


def nfe_xml(chave=CHAVE, dest=EMPRESA, emit=FORNECEDOR, valor="150.00", venc="2026-12-20"):
    return (f'<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><NFe><infNFe Id="NFe{chave}" versao="4.00">'
            f'<ide><nNF>123</nNF><serie>1</serie><dhEmi>2026-12-10T10:00:00-03:00</dhEmi><tpNF>1</tpNF><finNFe>1</finNFe></ide>'
            f'<emit><CNPJ>{emit}</CNPJ><xNome>FORNECEDOR TESTE LTDA</xNome></emit>'
            f'<dest><CNPJ>{dest}</CNPJ><xNome>LOJA TESTE</xNome></dest>'
            f'<det nItem="1"><prod><xProd>Caixa de papelão</xProd><CFOP>5102</CFOP><vProd>{valor}</vProd></prod></det>'
            f'<total><ICMSTot><vNF>{valor}</vNF></ICMSTot></total>'
            f'<cobr><dup><nDup>001</nDup><dVenc>{venc}</dVenc><vDup>{valor}</vDup></dup></cobr>'
            f'</infNFe></NFe></nfeProc>').encode()


def ret_dist(status, ult, max_nsu, docs):
    zips = "".join(f'<docZip NSU="{nsu}" schema="{schema}">{base64.b64encode(gzip.compress(xml)).decode()}</docZip>'
                   for nsu, schema, xml in docs)
    return ('<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body>'
            '<retDistDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01">'
            f'<tpAmb>1</tpAmb><cStat>{status}</cStat><xMotivo>ok</xMotivo><ultNSU>{ult}</ultNSU><maxNSU>{max_nsu}</maxNSU>'
            f'<loteDistDFeInt>{zips}</loteDistDFeInt></retDistDFeInt></soap:Body></soap:Envelope>').encode()


def pfx_de_teste():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"LOJA TESTE:{EMPRESA}")])
    agora = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome).public_key(key.public_key())
            .serial_number(1).not_valid_before(agora - timedelta(days=1)).not_valid_after(agora + timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return pkcs12.serialize_key_and_certificates(b"teste", key, cert, None, serialization.BestAvailableEncryption(b"1234"))


@pytest.fixture()
def loja(tmp_path, monkeypatch):
    for var in ("PRODUCAO", "RENDER", "MASTER_SENHA", "MASTER_LOGIN", "ZERAR_USUARIOS", "ZERAR_MASTER"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "teste.db"))
    monkeypatch.setenv("CHAVE_SEGREDOS_PATH", str(tmp_path / "secret.key"))
    monkeypatch.setenv("MASTER_SENHA", SENHA)
    monkeypatch.setenv("MASTER_LOGIN", "master")
    for nome in [m for m in sys.modules if m == "app" or m == "financeiro" or m.startswith("financeiro.")]:
        sys.modules.pop(nome, None)
    mod = importlib.import_module("app")
    mod.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    mod.init_db()
    conn = mod.db()
    conn.execute("INSERT INTO configuracoes(chave,valor) VALUES('empresa_cnpj',?) ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor", (EMPRESA,))
    conn.execute("INSERT INTO configuracoes(chave,valor) VALUES('empresa_uf','SP') ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor")
    conn.commit(); conn.close()
    cliente = mod.app.test_client()
    assert cliente.post("/login", data={"login": "master", "senha": SENHA}).status_code == 302
    yield mod, cliente, sys.modules["financeiro"]
    for nome in [m for m in sys.modules if m == "app" or m == "financeiro" or m.startswith("financeiro.")]:
        sys.modules.pop(nome, None)


def test_focus_nfe_saiu(loja):
    mod, cliente, _ = loja
    assert not hasattr(mod, "focus_requisicao") and not hasattr(mod, "emitir_nota")
    pagina = cliente.get("/configuracoes").get_data(as_text=True)
    assert "Focus" not in pagina and "FOCUS_NFE_TOKEN" not in pagina


def test_menu_e_telas_abrem_vazias(loja):
    _, cliente, _ = loja
    menu = cliente.get("/financeiro/fluxo-de-caixa").get_data(as_text=True)
    for rotulo in ("Notas Sefaz", "Contas a Pagar", "Contas a Receber", "Fluxo de Caixa"):
        assert rotulo in menu
    for url in ("/financeiro/notas-sefaz", "/financeiro/contas-a-pagar", "/financeiro/contas-a-receber",
                "/financeiro/contas-a-pagar?visao=baixadas", "/financeiro/fluxo-de-caixa"):
        resp = cliente.get(url)
        assert resp.status_code == 200, url


def test_operador_nao_acessa_quando_hierarquia_ligada(loja, monkeypatch):
    mod, _, _ = loja
    monkeypatch.setattr(mod, "HIERARQUIA_ATIVA", True)
    conn = mod.db()
    conn.execute("INSERT INTO usuarios(nome,login,senha_hash,perfil,ativo,loja_id) VALUES('op','op',?,'Operador de Balcão',1,1)",
                 (mod.generate_password_hash(SENHA),))
    conn.commit(); conn.close()
    outro = mod.app.test_client()
    assert outro.post("/login", data={"login": "op", "senha": SENHA}).status_code == 302
    assert outro.get("/financeiro/contas-a-pagar").status_code == 403


def test_contas_baixa_estorno_e_fluxo(loja):
    mod, cliente, fin = loja
    cliente.post("/financeiro/canais", data={"name": "Banco", "opening_balance": "1000,00"})
    hoje = date.today().isoformat()
    cliente.post("/financeiro/lancamento", data={"type": "Despesa", "party_name": "Aluguel", "amount": "300", "due_date": hoje})
    cliente.post("/financeiro/lancamento", data={"type": "Receita", "party_name": "Cliente A", "amount": "500.50", "due_date": hoje})
    conn = mod.db()
    desp = conn.execute("SELECT * FROM fin_transactions WHERE type='Despesa'").fetchone()
    rec = conn.execute("SELECT * FROM fin_transactions WHERE type='Receita'").fetchone()
    canal = conn.execute("SELECT id FROM fin_canais").fetchone()["id"]
    conn.close()
    assert desp["status"] == "Aguardando Pagamento" and rec["amount"] == 500.5
    assert "Aluguel" in cliente.get("/financeiro/contas-a-pagar").get_data(as_text=True)
    cliente.post(f"/financeiro/lancamento/{desp['id']}/baixar", data={"channel_id": canal, "data": hoje})
    pagina = cliente.get("/financeiro/fluxo-de-caixa").get_data(as_text=True)
    assert "R$ 700,00" in pagina          # saldo final realizado: 1000 - 300
    assert "R$ 500,50" in pagina          # previsto a receber
    pagas = cliente.get("/financeiro/contas-a-pagar?visao=baixadas").get_data(as_text=True)
    assert "Aluguel" in pagas
    cliente.post(f"/financeiro/lancamento/{desp['id']}/estornar")
    cliente.post(f"/financeiro/lancamento/{rec['id']}/excluir")
    conn = mod.db()
    assert conn.execute("SELECT status FROM fin_transactions WHERE id=?", (desp["id"],)).fetchone()["status"] == "Aguardando Pagamento"
    assert conn.execute("SELECT COUNT(*) n FROM fin_transactions WHERE id=?", (rec["id"],)).fetchone()["n"] == 0
    assert conn.execute("SELECT COUNT(*) n FROM logs_sistema WHERE acao='Financeiro: lançamento excluído'").fetchone()["n"] == 1
    conn.close()


def test_fluxo_semanal_sabado_a_sexta(loja):
    _, _, fin = loja
    assert fin.inicio_semana(date(2026, 12, 14)) == date(2026, 12, 12)   # segunda -> sábado anterior
    assert fin.inicio_semana(date(2026, 12, 12)) == date(2026, 12, 12)   # sábado
    assert fin.inicio_semana(date(2026, 12, 18)) == date(2026, 12, 12)   # sexta


def test_busca_sefaz_guarda_nota_e_lanca_conta_a_pagar(loja, monkeypatch):
    mod, cliente, fin = loja
    resp = cliente.post("/financeiro/notas-sefaz/certificado",
                        data={"arquivo": (__import__("io").BytesIO(pfx_de_teste()), "empresa.pfx"), "senha": "1234"},
                        content_type="multipart/form-data")
    assert resp.status_code == 302
    assert fin.get_setting("cert_pfx") and fin.get_setting("cert_validade")
    chamadas = []

    def transporte(metodo, url, corpo, cabecalhos, contexto):
        chamadas.append(url)
        if "NFeDistribuicaoDFe" in url:
            return 200, ret_dist("138", "5", "5", [("5", "procNFe_v4.00.xsd", nfe_xml())])
        return 200, b'{"StatusProcessamento":"NENHUM_DOCUMENTO_LOCALIZADO","LoteDFe":[]}'
    monkeypatch.setattr(fin, "DFE_TRANSPORT", transporte)
    tot = fin.captura_direta("teste")
    assert tot["guardadas"] == 1 and tot["contas_criadas"] == 1, tot
    conn = mod.db()
    conta = conn.execute("SELECT * FROM fin_transactions WHERE nf_chave=?", (CHAVE,)).fetchone()
    nota = conn.execute("SELECT * FROM fin_nf_recebidas WHERE chave=?", (CHAVE,)).fetchone()
    conn.close()
    assert conta["type"] == "Despesa" and conta["amount"] == 150.0 and conta["due_date"] == "2026-12-20"
    assert conta["party_name"] == "FORNECEDOR TESTE LTDA" and nota["xml"]
    # a SEFAZ pede 1 hora sem novidades: a segunda busca não consulta de novo
    antes = len(chamadas)
    tot = fin.captura_direta("teste")
    assert not any("NFeDistribuicaoDFe" in u for u in chamadas[antes:]) and tot["avisos"]
    # a mesma nota importada de novo não duplica a conta
    resp = cliente.post("/financeiro/notas-sefaz/importar", data={"arquivos": (__import__("io").BytesIO(nfe_xml()), "n.xml")},
                        content_type="multipart/form-data")
    conn = mod.db()
    assert conn.execute("SELECT COUNT(*) n FROM fin_transactions").fetchone()["n"] == 1
    conn.close()
    pagina = cliente.get("/financeiro/notas-sefaz").get_data(as_text=True)
    assert "FORNECEDOR TESTE LTDA" in pagina
    assert cliente.get(f"/financeiro/notas-sefaz/{nota['id']}/xml").data.startswith(b"<nfeProc")


def test_nota_de_terceiros_nao_e_guardada(loja):
    mod, _, fin = loja
    with pytest.raises(fin.FiscalServiceError):
        fin.nf_importar_xml(nfe_xml(dest="99888777000166"), "terceiro.xml", "teste")
    conn = mod.db()
    assert conn.execute("SELECT COUNT(*) n FROM fin_nf_recebidas").fetchone()["n"] == 0
    conn.close()
