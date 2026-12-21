"""DACE: a etiqueta da declaração mantém a DACE oficial da PPN (com o QR Code da própria DC-e)."""
import io

from test_financeiro import loja  # noqa: F401  (fixture)


def a4_ppn(texto_direita):
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    saida = io.BytesIO(); pdf = canvas.Canvas(saida, pagesize=A4)
    larg, alt = A4
    pdf.drawString(20, alt - 60, "ROTULO CORREIOS AB123456789BR")
    if texto_direita:
        pdf.drawString(larg / 2 + 20, alt - 60, texto_direita)
    pdf.save(); return saida.getvalue()


def textos(pdf_bytes):
    from pypdf import PdfReader
    return [p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf_bytes)).pages]


def test_mantem_dace_oficial_e_usa_a_propria_sem_ela(loja):  # noqa: F811
    mod, _, _ = loja
    cotacao = {"rastreio": "AB123456789BR", "etiqueta": "", "id": 1, "remetente_nome": "Fulano", "remetente_documento": "",
               "destinatario_nome": "Beltrano", "destinatario_documento": ""}
    doc = {"tipo_documento": "declaracao", "remetente_nome": "", "remetente_documento": "", "remetente_endereco": "",
           "destinatario_endereco": "", "conteudo_json": '[{"descricao":"Camiseta","quantidade":1,"valor":50}]'}
    com_dace = textos(mod.rotulo_oficial_com_documento(cotacao, doc, a4_ppn("DACE - CHAVE DE ACESSO DA DC-e")))
    assert len(com_dace) == 2 and "DACE - CHAVE" in com_dace[1]
    sem_dace = textos(mod.rotulo_oficial_com_documento(cotacao, doc, a4_ppn("")))
    assert len(sem_dace) == 2 and "DADOS DA DACE" in sem_dace[1]


def test_baixa_dace_da_dce_na_ppn(loja, monkeypatch):  # noqa: F811
    mod, _, _ = loja
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    saida = io.BytesIO(); pdf = canvas.Canvas(saida, pagesize=A4); pdf.drawString(40, 800, "DACE OFICIAL QR CODE CHAVE DC-e"); pdf.save()
    pedidos = []
    monkeypatch.setattr(mod, "baixar_dace_ppn", lambda ppn_id: pedidos.append(ppn_id) or saida.getvalue())
    cotacao = {"rastreio": "AB123456789BR", "etiqueta": "", "id": 1, "remetente_nome": "", "remetente_documento": "",
               "destinatario_nome": "", "destinatario_documento": ""}
    doc = {"tipo_documento": "declaracao", "remetente_nome": "", "remetente_documento": "", "remetente_endereco": "",
           "destinatario_endereco": "", "conteudo_json": "[]"}
    paginas = textos(mod.rotulo_oficial_com_documento(cotacao, doc, a4_ppn(""), "PPN123"))
    assert pedidos == ["PPN123"] and len(paginas) == 2 and "DACE OFICIAL QR CODE" in paginas[1]
    # se a PPN não entregar a DACE, continua saindo a declaração do sistema
    monkeypatch.setattr(mod, "baixar_dace_ppn", lambda ppn_id: (_ for _ in ()).throw(RuntimeError("sem DC-e")))
    assert "DADOS DA DACE" in textos(mod.rotulo_oficial_com_documento(cotacao, doc, a4_ppn(""), "PPN123"))[1]


def test_ppn_de_declaracao_pede_dce(loja, monkeypatch):  # noqa: F811
    mod, _, _ = loja
    import json as _json
    enviados = []

    class Resposta:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b'{"id": "1"}'

    def urlopen(req, timeout=0):
        enviados.append(_json.loads(req.data.decode()))
        return Resposta()
    monkeypatch.setattr(mod, "token_correios", lambda *a: "t")
    monkeypatch.setattr(mod.urllib.request, "urlopen", urlopen)
    campos = ["servicos_adicionais", "valor_declarado", "possui_bateria", "remetente_nome", "remetente_documento", "cep_origem",
              "remetente_rua", "remetente_numero", "remetente_complemento", "remetente_bairro", "remetente_cidade", "remetente_uf",
              "destinatario_nome", "destinatario_documento", "cep_destino", "destinatario_rua", "destinatario_numero",
              "destinatario_complemento", "destinatario_bairro", "destinatario_cidade", "destinatario_uf", "tipo_embalagem",
              "peso", "comprimento", "largura", "altura", "servico"]

    class Linha(dict):
        def keys(self): return list(super().keys())
    cotacao = Linha({c: "" for c in campos}); cotacao.update(servicos_adicionais="[]", possui_bateria="Não", servico="PAC", peso="500")
    mod.criar_prepostagem_ppn(cotacao, {"tipo_documento": "declaracao", "conteudo_json": '[{"descricao":"Bijuteria","quantidade":1,"valor":15}]'})
    mod.criar_prepostagem_ppn(cotacao, {"tipo_documento": "danfe", "numero_nota": "1", "chave_nfe": "1" * 44, "conteudo_json": "[]"})
    assert enviados[0].get("emiteDCe") == "S" and "emiteDCe" not in enviados[1]
