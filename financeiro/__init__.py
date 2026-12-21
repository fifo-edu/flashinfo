"""Financeiro no menu ADMINISTRATIVO: Notas Sefaz, Contas a Pagar, Contas a Receber e Fluxo de Caixa.

Código trazido do Financeiro AGF (repositório Fluxo-de-Caixa), sem nenhum dado de lá:
  - financeiro/fiscal/: os módulos de consulta à SEFAZ e ao Ambiente Nacional da NFS-e, copiados como estão
    (fiscal_http, sefaz_dfe, sefaz_evento, fiscal_parser, nfse_nacional e a cadeia ICP-Brasil);
  - este arquivo: a busca das notas recebidas (captura_nfe, captura_nfse_nacional, _dfe_guardar_xml,
    nf_buscar_por_chave, manifestação), a conta a pagar/receber gerada pela nota, as contas a pagar/receber
    e o fluxo de caixa semanal (sábado a sexta), adaptados ao Flask e ao banco SQLite da Envios Flash.

As tabelas ficam no próprio banco da loja com o prefixo fin_ e nascem vazias. Nada aqui apaga ou altera
dado existente da loja; toda exclusão fica no Log do sistema com a linha inteira.

O certificado A1 da empresa é cadastrado na tela Notas Sefaz (somente Master) e fica cifrado com a mesma
chave de segredos da loja. O CNPJ e a UF vêm de Configurações (dados da empresa).
"""
import base64
import json
import os
import re
import secrets
import ssl
import tempfile
import threading
import time
from datetime import date, datetime, timedelta
from xml.etree import ElementTree as ET

from flask import abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for

from financeiro.fiscal import fiscal_parser as FP
from financeiro.fiscal import nfse_nacional as NFSE_NAC
from financeiro.fiscal import sefaz_consulta as CONSULTA
from financeiro.fiscal import sefaz_dfe as DFE
from financeiro.fiscal import sefaz_evento as EVENTO
from financeiro.fiscal.fiscal_http import FiscalServiceError, urllib_transport

ICP_BRASIL_CA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fiscal", "icp_brasil_ca.pem")
DFE_TRANSPORT = urllib_transport   # trocado nos testes por um transporte falso
UF_IBGE = {"RO": "11", "AC": "12", "AM": "13", "RR": "14", "PA": "15", "AP": "16", "TO": "17", "MA": "21", "PI": "22",
           "CE": "23", "RN": "24", "PB": "25", "PE": "26", "AL": "27", "SE": "28", "BA": "29", "MG": "31", "ES": "32",
           "RJ": "33", "SP": "35", "PR": "41", "SC": "42", "RS": "43", "MS": "50", "MT": "51", "GO": "52", "DF": "53"}
MANIFESTO_EVENTOS = {"ciencia": EVENTO.CIENCIA, "confirmacao": EVENTO.CONFIRMACAO,
                     "desconhecimento": EVENTO.DESCONHECIMENTO, "nao_realizada": EVENTO.NAO_REALIZADA}
# Regra da SEFAZ: sem novidade (137) ou consumo indevido (656) => 1 hora sem consultar. Os 5 minutos de folga
# evitam o 656 que zera a contagem de novo (Financeiro AGF, 08/12/2026).
DFE_ESPERA = timedelta(hours=1, minutes=5)
DFE_MAX_RODADAS = 20

TIPOS = ("Despesa", "Receita")
ABERTOS = ("Aguardando Pagamento", "Previsto")
STATUS = ("Aguardando Pagamento", "Previsto", "Efetivado", "Cancelado")
PERFIS = ("Administrador", "Master")

SCHEMA = """
CREATE TABLE IF NOT EXISTS fin_config(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS fin_canais(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
  opening_balance REAL NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, created_at TEXT);
CREATE TABLE IF NOT EXISTS fin_transactions(id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, status TEXT NOT NULL,
  tax_id TEXT, party_name TEXT, issue_date TEXT, due_date TEXT, classification TEXT, category TEXT, sub_category TEXT,
  amount REAL NOT NULL DEFAULT 0, document_no TEXT, notes TEXT, source TEXT, channel_id INTEGER, payment_method TEXT,
  nf_chave TEXT, created_at TEXT, created_by TEXT, updated_at TEXT, updated_by TEXT);
CREATE INDEX IF NOT EXISTS idx_fin_transactions_venc ON fin_transactions(type, status, due_date);
CREATE TABLE IF NOT EXISTS fin_nf_recebidas(id INTEGER PRIMARY KEY AUTOINCREMENT, tipo TEXT NOT NULL, chave TEXT UNIQUE NOT NULL,
  cnpj_empresa TEXT, nome_emitente TEXT, documento_emitente TEXT, valor_total REAL, data_emissao TEXT, situacao TEXT,
  manifestacao TEXT, versao INTEGER, raw_json TEXT, xml BLOB, consultado_em TEXT, consultado_por TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS fin_nf_canceladas(chave TEXT PRIMARY KEY, fonte TEXT, created_at TEXT);
"""

# Preenchido por init_app com as funções da loja (banco, configurações, cifra de segredos).
_loja = {}
_tabelas_ok = False
DFE_CAPTURA_LOCK = threading.Lock()
JOBS = {}
JOBS_LOCK = threading.Lock()


# ----------------- utilitários -----------------
def digits(value):
    return re.sub(r"\D", "", str(value or ""))


def now():
    return datetime.now().isoformat(timespec="seconds")


def db():
    global _tabelas_ok
    conn = _loja["db"]()
    if not _tabelas_ok:
        conn.executescript(SCHEMA)
        conn.commit()
        _tabelas_ok = True
    return conn


def usuario_nome():
    try:
        return (session.get("usuario") or {}).get("nome") or "Sistema"
    except RuntimeError:   # fora de uma requisição (busca em segundo plano)
        return "Sistema"


def log_event(acao, detalhes, usuario=None):
    """Log do sistema da loja (tela Log). Funciona também na busca em segundo plano, sem sessão."""
    if not isinstance(detalhes, str):
        detalhes = json.dumps(detalhes, ensure_ascii=False, default=str)
    try:
        u = session.get("usuario") or {}
    except RuntimeError:
        u = {}
    conn = _loja["db"]()
    conn.execute("INSERT INTO logs_sistema(criado_em,usuario_id,usuario_nome,acao,detalhes) VALUES(?,?,?,?,?)",
                 (now(), u.get("id"), usuario or u.get("nome") or "Sistema", acao, detalhes[:20000]))
    conn.commit(); conn.close()


def get_setting(key, default=""):
    conn = db()
    row = conn.execute("SELECT value FROM fin_config WHERE key=?", (key,)).fetchone()
    conn.close()
    return row["value"] if row and row["value"] is not None else default


def set_setting(key, value):
    conn = db()
    conn.execute("INSERT INTO fin_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
    conn.commit(); conn.close()


def valor(texto):
    """'1.234,56', '1234.56' ou número -> float."""
    if isinstance(texto, (int, float)):
        return float(texto)
    t = str(texto or "").strip().replace("R$", "").replace(" ", "")
    if "," in t:
        t = t.replace(".", "").replace(",", ".")
    try:
        return round(float(t), 2)
    except ValueError:
        return 0.0


def data_iso(texto):
    """'AAAA-MM-DD' ou 'DD/MM/AAAA' -> 'AAAA-MM-DD' ('' se inválida)."""
    t = str(texto or "").strip()[:10]
    for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(t, fmt).date().isoformat()
        except ValueError:
            pass
    return ""


def empresa():
    cfg = _loja["settings"]()
    return {"cnpj": digits(cfg.get("empresa_cnpj")), "uf": (cfg.get("empresa_uf") or "").strip().upper(),
            "nome": cfg.get("empresa_nome") or ""}


def own_cnpjs():
    cnpj = empresa()["cnpj"]
    return {cnpj} if len(cnpj) == 14 else set()


# ----------------- certificado A1 e ambiente -----------------
def dfe_ambiente():
    v = (os.environ.get("FISCAL_AMBIENTE") or "producao").strip().lower()
    return v if v in ("producao", "homologacao") else "producao"


def dfe_uf_code():
    return digits(os.environ.get("COMPANY_UF_CODE") or "") or UF_IBGE.get(empresa()["uf"], "35")


def certificado_salvo():
    pfx_enc = get_setting("cert_pfx")
    if not pfx_enc:
        return b"", b""
    pfx = base64.b64decode(_loja["decrypt"](pfx_enc) or "")
    senha = (_loja["decrypt"](get_setting("cert_senha")) or "").encode()
    return pfx, senha


def ssl_context_certificado(pfx, senha):
    """SSLContext com o certificado A1 (mTLS). A verificação TLS continua ligada: só soma a cadeia ICP-Brasil
    (que o Python não traz) às autoridades padrão."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    key, cert, chain = pkcs12.load_key_and_certificates(pfx, senha or None)
    if key is None or cert is None:
        raise FiscalServiceError("O arquivo do certificado A1 não tem a chave privada.")
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(ICP_BRASIL_CA)
    if os.environ.get("SEFAZ_CA_BUNDLE"):
        ctx.load_verify_locations(os.environ["SEFAZ_CA_BUNDLE"])
    with tempfile.TemporaryDirectory() as td:
        kp, cp = os.path.join(td, "k.pem"), os.path.join(td, "c.pem")
        with open(kp, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with open(cp, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
            for ch in chain or []:
                f.write(ch.public_bytes(serialization.Encoding.PEM))
        ctx.load_cert_chain(cp, kp)
    return ctx


def dfe_certificado():
    """(contexto mTLS, pfx, senha) do certificado A1 cadastrado; erro claro se não houver."""
    try:
        pfx, senha = certificado_salvo()
    except Exception as e:
        raise FiscalServiceError(f"O certificado A1 cadastrado não pôde ser aberto ({e}). Cadastre de novo o arquivo .pfx e a senha.")
    if not pfx:
        raise FiscalServiceError("Cadastre o certificado digital A1 da empresa na tela Notas Sefaz.")
    try:
        ctx = ssl_context_certificado(pfx, senha)
    except FiscalServiceError:
        raise
    except Exception as e:
        raise FiscalServiceError(f"O certificado A1 cadastrado não pôde ser aberto ({e}). Cadastre de novo o arquivo .pfx e a senha.")
    return ctx, pfx, senha


def validade_certificado(pfx, senha):
    from cryptography.hazmat.primitives.serialization import pkcs12
    _, cert, _ = pkcs12.load_key_and_certificates(pfx, senha or None)
    if not cert:
        return ""
    dt = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return dt.date().isoformat()


# ----------------- notas recebidas -----------------
def nf_so_transporte(p):
    """A empresa aparece só como transportadora: a nota não vira conta."""
    own = own_cnpjs()
    if not own:
        return False
    return (digits((p.get("carrier") or {}).get("tax_id")) in own
            and digits((p.get("taker") or {}).get("tax_id")) not in own
            and digits((p.get("provider") or {}).get("tax_id")) not in own)


def nf_papel_empresa(p):
    """'emitente', 'tomador', 'transporte' ou None (a nota não é da empresa). Sem CNPJ cadastrado não filtra."""
    own = own_cnpjs()
    if not own:
        return "sem_cnpj"
    if digits((p.get("provider") or {}).get("tax_id")) in own:
        return "emitente"
    if digits((p.get("taker") or {}).get("tax_id")) in own:
        return "tomador"
    if nf_so_transporte(p):
        return "transporte"
    return None


def nf_conta_tipo(p):
    """'Despesa' (a empresa é a tomadora), 'Receita' (a empresa emitiu) ou None (não vira conta)."""
    if not p or nf_so_transporte(p):
        return None
    own = own_cnpjs()
    if digits((p.get("taker") or {}).get("tax_id")) in own:
        return "Despesa"
    if digits((p.get("provider") or {}).get("tax_id")) in own:
        return "Receita"
    return None


def nf_cancelada(conn, chave):
    return bool(chave) and bool(conn.execute("SELECT 1 FROM fin_nf_canceladas WHERE chave=?", (chave,)).fetchone())


def nf_vencimento_blob(blob):
    """{'vencimento', 'parcelas'}: NF-e pelas duplicatas (cobr/dup/dVenc; a primeira). Sem vencimento: ''."""
    vazio = {"vencimento": "", "parcelas": []}
    try:
        root = ET.fromstring(blob)
    except ET.ParseError:
        return vazio
    parc = []
    for el in root.iter():
        if not isinstance(el.tag, str) or el.tag.split("}")[-1] != "dup":
            continue
        f = {x.tag.split("}")[-1]: (x.text or "").strip() for x in el if isinstance(x.tag, str)}
        d = data_iso(f.get("dVenc"))
        if d:
            parc.append({"numero": f.get("nDup", ""), "vencimento": d, "valor": valor(f.get("vDup"))})
    if parc:
        parc.sort(key=lambda x: x["vencimento"])
        return {"vencimento": parc[0]["vencimento"], "parcelas": parc}
    return vazio


def nf_doc_from_xml(conn, blob, fonte, nsu=""):
    """Lê o XML oficial (NF-e, NFS-e nacional ou ABRASF) no formato de fin_nf_recebidas."""
    p = FP.parse_fiscal_xml(blob)
    try:
        versao = int(nsu)
    except (TypeError, ValueError):
        versao = None
    doc = {"tipo": "nfe" if p["kind"] == "NF-e" else "nfse", "chave": p["access_key"], "data_emissao": p["issue_date"],
           "nome_emitente": p["provider"]["name"], "documento_emitente": p["provider"]["tax_id"], "valor_total": p["gross_amount"],
           "situacao": "cancelada" if (p.get("cancelled") or nf_cancelada(conn, p.get("access_key"))) else "autorizada",
           "manifestacao": None, "versao": versao,
           "raw": {"fonte": fonte, "nsu": nsu, "numero": p["number"], "serie": p["series"], "leiaute": p["layout"],
                   "destinatario": p["taker"], "transportador": p["carrier"], "valor_liquido": p["net_amount"],
                   "retencoes": p["retained_amount"], "iss_retido": p["iss_retained"], "descricao": (p["description"] or "")[:500]}}
    if nf_so_transporte(p):
        doc["raw"]["transporte"] = True
    return doc, p


def nf_recebida_guardar(conn, doc, cnpj, user, blob=None):
    """Grava (ou completa) a nota pela chave. Devolve {'ok', 'xml_novo'}: xml_novo quando o XML chegou agora."""
    if not doc.get("chave"):
        return {"ok": False}
    atual = conn.execute("SELECT id, xml FROM fin_nf_recebidas WHERE chave=?", (doc["chave"],)).fetchone()
    raw = json.dumps(doc.get("raw") or {}, ensure_ascii=False)
    if atual:
        if blob and not atual["xml"]:
            conn.execute("""UPDATE fin_nf_recebidas SET xml=?, raw_json=?, nome_emitente=?, documento_emitente=?, valor_total=?,
                            data_emissao=?, situacao=CASE WHEN situacao='cancelada' THEN situacao ELSE ? END, updated_at=? WHERE id=?""",
                         (blob, raw, doc["nome_emitente"], doc["documento_emitente"], valor(doc["valor_total"]),
                          doc["data_emissao"], doc["situacao"], now(), atual["id"]))
            return {"ok": True, "xml_novo": True}
        return {"ok": False}
    conn.execute("""INSERT INTO fin_nf_recebidas(tipo,chave,cnpj_empresa,nome_emitente,documento_emitente,valor_total,data_emissao,
                    situacao,manifestacao,versao,raw_json,xml,consultado_em,consultado_por,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (doc["tipo"], doc["chave"], cnpj, doc["nome_emitente"], digits(doc["documento_emitente"]), valor(doc["valor_total"]),
                  doc["data_emissao"], doc["situacao"], doc["manifestacao"], doc["versao"], raw, blob, now(), user, now()))
    return {"ok": True, "xml_novo": bool(blob)}


def nf_conta_da_nota(conn, blob, user):
    """Lança a conta a pagar (empresa tomadora) ou a receber (empresa emitente) da nota, uma vez só por chave.
    Nota cancelada nunca vira conta. Devolve {'status': 'criada'|'existente'|'fora'|'cancelada'|'erro', ...}."""
    try:
        p = FP.parse_fiscal_xml(blob)
    except FP.FiscalParseError as e:
        return {"status": "erro", "erro": f"XML ilegível: {e}"}
    tipo = nf_conta_tipo(p)
    if not tipo:
        return {"status": "fora"}
    chave = str(p.get("access_key") or "")
    if p.get("cancelled") or nf_cancelada(conn, chave):
        return {"status": "cancelada", "tipo": tipo, "chave": chave}
    if chave and conn.execute("SELECT 1 FROM fin_transactions WHERE nf_chave=?", (chave,)).fetchone():
        return {"status": "existente", "tipo": tipo, "chave": chave}
    lado = p["taker"] if tipo == "Receita" else p["provider"]
    venc = nf_vencimento_blob(blob)
    emissao = str(p.get("issue_date") or "")[:10]
    notas = [f"{p['kind']} chave {chave}"] if chave else []
    if len(venc["parcelas"]) > 1:
        notas.append("Parcelas da nota: " + "; ".join(
            f"{x['numero'] or i + 1} venc. {x['vencimento']} R$ {x['valor']:.2f}" for i, x in enumerate(venc["parcelas"])))
    if not venc["vencimento"]:
        notas.append("Vencimento não consta na nota: lançado na data de emissão.")
    pagamento = ", ".join(p.get("payment_methods") or [])
    conn.execute("""INSERT INTO fin_transactions(type,status,tax_id,party_name,issue_date,due_date,classification,category,amount,
                    document_no,notes,source,payment_method,nf_chave,created_at,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (tipo, "Aguardando Pagamento", digits(lado.get("tax_id")), lado.get("name") or "", emissao,
                  venc["vencimento"] or emissao, "Fornecedor" if tipo == "Despesa" else "Cliente", p["kind"],
                  round(float(p.get("gross_amount") or 0), 2), str(p.get("number") or ""), " | ".join(notas),
                  "Notas Sefaz", pagamento, chave or None, now(), user))
    return {"status": "criada", "tipo": tipo, "chave": chave}


def nf_tirar_conta_cancelada(conn, chave, user):
    """Nota cancelada: a conta ainda em aberto sai (exclusão no Log); a já baixada fica e vira aviso."""
    out = {"contas_excluidas": [], "mantidas": []}
    for t in conn.execute("SELECT * FROM fin_transactions WHERE nf_chave=?", (chave,)).fetchall():
        t = dict(t)
        if t["status"] not in ABERTOS:
            lado = "a receber" if t["type"] == "Receita" else "a pagar"
            out["mantidas"].append(f"Nota {t['document_no'] or chave} cancelada, mas a conta {lado} #{t['id']} ({t['party_name']}) já foi baixada: confira.")
            continue
        conn.execute("DELETE FROM fin_transactions WHERE id=?", (t["id"],))
        out["contas_excluidas"].append(t)
    return out


def _dfe_tot():
    return {"nfe": 0, "nfse": 0, "guardadas": 0, "resumos": 0, "canceladas": 0, "proprias_ignoradas": 0,
            "terceiros_ignoradas": 0, "contas_criadas": 0, "erros": 0, "amostra_erros": [], "avisos": []}


def _dfe_erro(tot, msg):
    tot["erros"] += 1
    if len(tot["amostra_erros"]) < 8:
        tot["amostra_erros"].append(str(msg)[:220])


def _dfe_conta(tot, r):
    if r.get("status") == "criada":
        tot["contas_criadas"] += 1
    elif r.get("status") == "erro":
        _dfe_erro(tot, f"conta da nota {r.get('chave') or ''}: {r.get('erro')}")


def _dfe_guardar_xml(tot, blob, cnpj, fonte, nsu, user):
    conn = db()
    try:
        try:
            doc, p = nf_doc_from_xml(conn, blob, fonte, nsu)
        except FP.FiscalParseError as e:
            return _dfe_erro(tot, f"{fonte} NSU {nsu}: {e}")
        papel = nf_papel_empresa(p)
        if papel == "emitente":
            tot["proprias_ignoradas"] += 1   # nota emitida pela própria empresa: não é recebida
            if not str(fonte).startswith("upload"):   # a que vem dos órgãos oficiais vira conta a receber
                _dfe_conta(tot, nf_conta_da_nota(conn, blob, user))
            conn.commit()
            return
        if papel is None:   # a empresa não é emitente nem tomadora: não é do financeiro
            tot["terceiros_ignoradas"] += 1
            return
        r = nf_recebida_guardar(conn, doc, cnpj, user, blob)
        if r.get("ok"):
            tot[doc["tipo"]] += 1
            tot["guardadas"] += 1
        if r.get("xml_novo") and nf_conta_tipo(p):
            _dfe_conta(tot, nf_conta_da_nota(conn, blob, user))
        conn.commit()
    finally:
        conn.close()


def _dfe_evento(tot, blob, user):
    """Evento de cancelamento distribuído pela SEFAZ/Ambiente Nacional: marca a nota e tira a conta em aberto."""
    chave = FP.cancellation_event(blob)
    if not chave:
        return
    conn = db()
    conn.execute("INSERT INTO fin_nf_canceladas(chave,fonte,created_at) VALUES(?,?,?) ON CONFLICT(chave) DO NOTHING",
                 (chave, "evento de cancelamento", now()))
    if conn.execute("UPDATE fin_nf_recebidas SET situacao='cancelada', updated_at=? WHERE chave=?", (now(), chave)).rowcount:
        tot["canceladas"] += 1
    r = nf_tirar_conta_cancelada(conn, chave, user)
    conn.commit(); conn.close()
    for t in r["contas_excluidas"]:
        log_event("Financeiro: conta excluída (nota cancelada)", {"chave": chave, "lancamento": t}, user)
    tot["avisos"] += r["mantidas"]


def captura_nfe(ctx, cnpj, user, tot):
    k_nsu, k_prox = f"dfe_nfe_ult_nsu_{cnpj}", f"dfe_nfe_proxima_{cnpj}"
    prox = get_setting(k_prox)
    if prox and prox > now():
        tot["avisos"].append(f"NF-e: a SEFAZ só aceita nova consulta a partir de {prox[11:16]} (regra de 1 hora sem novidades).")
        return
    env, uf = dfe_ambiente(), dfe_uf_code()
    def espera():
        set_setting(k_prox, (datetime.now() + DFE_ESPERA).isoformat(timespec="seconds"))
    for _ in range(DFE_MAX_RODADAS):
        ult = get_setting(k_nsu) or "0"
        resp = DFE.query(ctx, cnpj, uf, env, ult_nsu=ult, transport=DFE_TRANSPORT)
        if resp["status"] not in (DFE.DOCUMENTS_FOUND, DFE.NO_DOCUMENTS):
            if resp["status"] == DFE.TOO_MANY_REQUESTS:
                espera()
            return _dfe_erro(tot, f"NF-e: SEFAZ {resp['status']} {resp['reason']}")
        for d in resp["documents"]:
            schema = d["schema"]
            if schema.startswith("procNFe"):
                _dfe_guardar_xml(tot, d["xml"], cnpj, "sefaz", d["nsu"], user)
            elif schema.startswith("resNFe"):
                s = DFE.summary_from_resnfe(d["xml"])
                if not s["access_key"]:
                    continue
                try:
                    nsu = int(d["nsu"])
                except ValueError:
                    nsu = None
                doc = {"tipo": "nfe", "chave": s["access_key"], "data_emissao": s["issue_date"], "nome_emitente": s["issuer_name"],
                       "documento_emitente": s["issuer_tax_id"], "valor_total": s["amount"],
                       "situacao": (s["situation"] or "").lower() or None, "manifestacao": None, "versao": nsu,
                       "raw": {"fonte": "sefaz", "nsu": d["nsu"], "resumo": True,
                               "aviso": "Só o resumo: o XML completo vem depois da Ciência da Operação."}}
                conn = db()
                if nf_recebida_guardar(conn, doc, cnpj, user).get("ok"):
                    tot["resumos"] += 1
                conn.commit(); conn.close()
            else:
                _dfe_evento(tot, d["xml"], user)
        if resp["ult_nsu"]:
            set_setting(k_nsu, resp["ult_nsu"])
        if resp["status"] == DFE.NO_DOCUMENTS or resp["ult_nsu"] == resp["max_nsu"]:
            espera()
            break


def captura_nfse_nacional(ctx, cnpj, user, tot):
    k_nsu, env = f"dfe_nfse_ult_nsu_{cnpj}", dfe_ambiente()
    for _ in range(DFE_MAX_RODADAS):
        ult = int(get_setting(k_nsu) or 0)
        resp = NFSE_NAC.distribution(ctx, cnpj, env, ult, transport=DFE_TRANSPORT)
        for e in resp["errors"]:
            _dfe_erro(tot, f"NFS-e: {e}")
        for d in resp["documents"]:
            if d["type"] == "NFSE" and d["xml"]:
                _dfe_guardar_xml(tot, d["xml"], cnpj, "nfse_nacional", d["nsu"], user)
            elif d["type"] == "EVENTO" and d["xml"]:
                _dfe_evento(tot, d["xml"], user)
        nsus = [int(d["nsu"]) for d in resp["documents"] if str(d["nsu"]).isdigit()]
        if not nsus or max(nsus) <= ult:
            break
        set_setting(k_nsu, str(max(nsus)))


def captura_direta(user, andamento=None):
    """Busca as NF-e (SEFAZ) e NFS-e (Ambiente Nacional) do CNPJ da empresa. Uma busca de cada vez."""
    cnpjs = sorted(own_cnpjs())
    if not cnpjs:
        raise FiscalServiceError("Cadastre o CNPJ da empresa em Configurações.")
    if andamento is not None:
        andamento["passo"] = "aguardando outra busca de notas terminar"
    with DFE_CAPTURA_LOCK:
        ctx, _, _ = dfe_certificado()
        tot = _dfe_tot()
        if andamento is not None:
            andamento["parcial"] = tot
        for cnpj in cnpjs:
            for nome, passo in (("NF-e", captura_nfe), ("NFS-e nacional", captura_nfse_nacional)):
                if andamento is not None:
                    andamento["passo"] = f"{nome} {cnpj}"
                try:
                    passo(ctx, cnpj, user, tot)
                except FiscalServiceError as e:
                    _dfe_erro(tot, f"{nome}: {e}")
                except Exception as e:
                    _dfe_erro(tot, f"{nome}: {e.__class__.__name__}: {e}")
    set_setting("dfe_ultima_captura", now())
    log_event("Financeiro: busca de notas na Sefaz", {k: v for k, v in tot.items() if k != "avisos"}, user)
    return tot


def nf_buscar_por_chave(chave, user):
    """Traz uma nota pela chave de acesso: NF-e pela SEFAZ (consChNFe) e NFS-e nacional pela SEFIN."""
    chave = digits(chave)
    if len(chave) not in (44, 50):
        raise FiscalServiceError("A chave de acesso tem 44 dígitos (NF-e) ou 50 (NFS-e).", status=400)
    cnpj = next(iter(sorted(own_cnpjs())), "")
    if not cnpj:
        raise FiscalServiceError("Cadastre o CNPJ da empresa em Configurações.")
    ctx, _, _ = dfe_certificado()
    env, tot = dfe_ambiente(), _dfe_tot()
    if len(chave) == 50:
        _dfe_guardar_xml(tot, NFSE_NAC.by_key(ctx, chave, env, transport=DFE_TRANSPORT), cnpj, "nfse_nacional", "", user)
    else:
        resp = DFE.query(ctx, cnpj, dfe_uf_code(), env, access_key=chave, transport=DFE_TRANSPORT)
        proc = [d for d in resp["documents"] if d["schema"].startswith("procNFe")]
        if proc:
            _dfe_guardar_xml(tot, proc[0]["xml"], cnpj, "sefaz", proc[0]["nsu"], user)
        elif any(d["schema"].startswith("resNFe") for d in resp["documents"]):
            raise FiscalServiceError("A SEFAZ só entrega o resumo desta NF-e: dê a Ciência da Operação e busque de novo.", status=409)
        else:
            raise FiscalServiceError(f"SEFAZ {resp['status']}: {resp['reason'] or 'nota não encontrada'}.", status=404)
    if tot["erros"]:
        raise FiscalServiceError("; ".join(tot["amostra_erros"]), status=400)
    if tot["terceiros_ignoradas"]:
        raise FiscalServiceError("Esta nota não é da empresa: o CNPJ da empresa não é o emitente nem o tomador. Ela não foi guardada.", status=400)
    return tot


def documento_balcao(chave):
    """Nota ou cupom que o cliente traz ao balcão (F5 e ENVIO): o que a chave diz e, para NF-e e NFC-e, a
    situação na SEFAZ com o certificado A1 da loja. Valor e itens de nota de terceiro a SEFAZ não entrega."""
    dados = CONSULTA.interpretar_chave(chave)
    dados["sefaz"], dados["aviso"] = None, ""
    if dados["modelo"] == "59":
        dados["aviso"] = "CF-e SAT não tem consulta pela chave na SEFAZ: confira o cupom em mãos."
        return dados
    try:
        ctx, _, _ = dfe_certificado()
        dados["sefaz"] = CONSULTA.consultar(ctx, dados["chave"], dfe_ambiente(), transport=DFE_TRANSPORT)
    except FiscalServiceError as e:
        if getattr(e, "status", None) == 400:
            raise
        dados["aviso"] = f"Situação na SEFAZ não consultada: {e}"
    return dados


def nf_manifestar_direto(chaves, tipo, justificativa, user):
    """Manifestação do destinatário direto na SEFAZ (evento assinado com o A1). Depois da ciência ou da
    confirmação tenta trazer o XML completo. Devolve {chave: {status, reason, protocol, ok}}."""
    if tipo not in MANIFESTO_EVENTOS:
        raise FiscalServiceError("Tipo de manifestação inválido", status=400)
    ctx, pfx, pw = dfe_certificado()
    cnpj = next(iter(sorted(own_cnpjs())), "")
    res = EVENTO.send_events(ctx, chaves, cnpj, dfe_ambiente(), pfx, pw, event_type=MANIFESTO_EVENTOS[tipo],
                             justification=justificativa or "", transport=DFE_TRANSPORT)
    out = {}
    for chave in chaves:
        r = dict(res.get(chave) or {"status": "", "reason": "sem retorno da SEFAZ", "protocol": ""})
        r["ok"] = r["status"] in EVENTO.ACCEPTED
        if r["ok"]:
            conn = db()
            conn.execute("UPDATE fin_nf_recebidas SET manifestacao=?, updated_at=? WHERE chave=?", (tipo, now(), chave))
            conn.commit(); conn.close()
            if tipo in ("ciencia", "confirmacao"):
                try:
                    nf_buscar_por_chave(chave, user); r["xml"] = True
                except FiscalServiceError:
                    r["xml"] = False   # a SEFAZ pode levar alguns minutos para liberar: a próxima busca traz
        out[chave] = r
    log_event("Financeiro: manifestação de NF-e", {"tipo": tipo, "resultado": out}, user)
    return out


def nf_importar_xml(blob, nome, user):
    """XML enviado pela tela: guarda como nota recebida (a nota emitida pela própria empresa é recusada)."""
    if len(blob or b"") > 5 * 1024 * 1024:
        raise FiscalServiceError(f"{nome}: arquivo maior que 5 MB.", status=400)
    tot = _dfe_tot()
    _dfe_guardar_xml(tot, blob, next(iter(sorted(own_cnpjs())), ""), "upload " + nome, "", user)
    if tot["erros"]:
        raise FiscalServiceError(tot["amostra_erros"][0], status=400)
    if tot["proprias_ignoradas"]:
        raise FiscalServiceError(f"{nome}: nota emitida pela própria empresa, não é recebida.", status=400)
    if tot["terceiros_ignoradas"]:
        raise FiscalServiceError(f"{nome}: a empresa não é emitente nem tomadora desta nota; ela não foi guardada.", status=400)
    return tot


# A busca pode levar minutos: roda em segundo plano e a tela acompanha (mesma solução do Financeiro AGF).
def busca_iniciar(user, funcao):
    with JOBS_LOCK:
        for k, v in list(JOBS.items()):
            if v["fim"] and time.time() - v["fim"] > 3600:
                JOBS.pop(k, None)
        for k, v in JOBS.items():
            if not v["fim"]:
                return k
        job = secrets.token_hex(8)
        JOBS[job] = {"user": user, "andamento": {"passo": "iniciando"}, "res": None, "fim": None}
    j = JOBS[job]

    def rodar():
        try:
            res = {"ok": True, **funcao(j["andamento"])}
        except FiscalServiceError as e:
            res = {"error": f"Erro ao buscar notas: {e}"}
        except Exception as e:
            res = {"error": f"Erro ao buscar notas: {e.__class__.__name__}: {e}"}
        with JOBS_LOCK:
            j.update(res=res, fim=time.time())
    threading.Thread(target=rodar, daemon=True).start()
    return job


def resumo_busca(tot):
    partes = [f"{tot.get('guardadas', 0)} nota(s) guardada(s)", f"{tot.get('resumos', 0)} resumo(s) de NF-e",
              f"{tot.get('contas_criadas', 0)} conta(s) lançada(s)"]
    if tot.get("canceladas"):
        partes.append(f"{tot['canceladas']} cancelada(s)")
    if tot.get("erros"):
        partes.append(f"{tot['erros']} erro(s): " + "; ".join(tot.get("amostra_erros") or []))
    return ". ".join(partes) + "." + ("" if not tot.get("avisos") else " " + " ".join(tot["avisos"]))


# ----------------- contas a pagar / receber e fluxo de caixa -----------------
def canais(conn, todos=False):
    sql = "SELECT * FROM fin_canais" + ("" if todos else " WHERE active=1") + " ORDER BY name"
    return conn.execute(sql).fetchall()


def saldo_inicial(conn, de):
    """Saldo dos canais + tudo o que foi efetivado antes de `de` (mesma regra do Financeiro AGF)."""
    total = conn.execute("SELECT COALESCE(SUM(opening_balance),0) s FROM fin_canais WHERE active=1").fetchone()["s"]
    if de:
        mov = conn.execute("""SELECT COALESCE(SUM(CASE WHEN type='Receita' THEN amount ELSE -amount END),0) s FROM fin_transactions
                              WHERE status='Efetivado' AND COALESCE(due_date,'')<>'' AND due_date<?""", (de,)).fetchone()["s"]
        total += mov
    return round(total, 2)


def inicio_semana(d):
    """Sábado que abre a semana (o fluxo do Financeiro AGF vai de sábado a sexta)."""
    return d - timedelta(days=(d.weekday() + 2) % 7)


def numero_semana(inicio):
    fim = inicio + timedelta(days=6)
    primeira = inicio_semana(date(fim.year, 1, 1))
    return (inicio - primeira).days // 7 + 1


def fluxo_semanal(rows, abertura):
    """Realizado = Efetivado; previsto = em aberto, mostrado à parte e somado só no saldo projetado."""
    semanas = {}
    for t in rows:
        try:
            d = date.fromisoformat(str(t["due_date"])[:10])
        except ValueError:
            continue
        ini = inicio_semana(d)
        w = semanas.setdefault(ini, {"inicio": ini, "fim": ini + timedelta(days=6), "entradas": 0.0, "saidas": 0.0,
                                     "prev_entradas": 0.0, "prev_saidas": 0.0, "itens": []})
        prev = t["status"] != "Efetivado"
        chave = ("prev_" if prev else "") + ("entradas" if t["type"] == "Receita" else "saidas")
        w[chave] += float(t["amount"] or 0)
        w["itens"].append(t)
    saida, corrente, projetado = [], abertura, abertura
    for ini in sorted(semanas):
        w = semanas[ini]
        w["numero"] = numero_semana(ini)
        w["saldo_inicial"] = round(corrente, 2)
        w["resultado"] = round(w["entradas"] - w["saidas"], 2)
        corrente = round(corrente + w["resultado"], 2)
        projetado = round(projetado + w["resultado"] + w["prev_entradas"] - w["prev_saidas"], 2)
        w["saldo_final"], w["saldo_projetado"] = corrente, projetado
        saida.append(w)
    return saida


def lancamento_do_form(form):
    tipo = form.get("type", "")
    if tipo not in TIPOS:
        raise ValueError("Tipo de lançamento inválido.")
    status = form.get("status") or "Aguardando Pagamento"
    if status not in STATUS:
        raise ValueError("Status inválido.")
    nome = (form.get("party_name") or "").strip()
    quantia = valor(form.get("amount"))
    venc = data_iso(form.get("due_date"))
    if not nome or quantia <= 0 or not venc:
        raise ValueError("Preencha fornecedor/cliente, valor maior que zero e vencimento.")
    canal = form.get("channel_id", type=int) if hasattr(form, "getlist") else form.get("channel_id")
    return {"type": tipo, "status": status, "tax_id": digits(form.get("tax_id")), "party_name": nome[:200],
            "issue_date": data_iso(form.get("issue_date")), "due_date": venc,
            "classification": (form.get("classification") or "").strip()[:120], "category": (form.get("category") or "").strip()[:120],
            "sub_category": (form.get("sub_category") or "").strip()[:120], "amount": quantia,
            "document_no": (form.get("document_no") or "").strip()[:60], "notes": (form.get("notes") or "").strip()[:2000],
            "channel_id": canal or None, "payment_method": (form.get("payment_method") or "").strip()[:60]}


# ----------------- rotas -----------------
def init_app(app, *, db_func, perfis_permitidos, settings_func, encrypt_func, decrypt_func):
    _loja.update(db=db_func, settings=settings_func, encrypt=encrypt_func, decrypt=decrypt_func)
    admin = perfis_permitidos(*PERFIS)
    master = perfis_permitidos("Master")
    PAGINAS = {"pagar": ("Despesa", "Contas a Pagar", "Contas Pagas", "Fornecedor"),
               "receber": ("Receita", "Contas a Receber", "Contas Recebidas", "Cliente")}

    def voltar(padrao):
        destino = request.form.get("voltar") or ""
        return redirect(destino if destino.startswith("/financeiro/") else url_for(padrao))

    @app.route("/financeiro/contas-a-pagar", endpoint="fin_contas_pagar")
    @admin
    def contas_pagar():
        return tela_contas("pagar")

    @app.route("/financeiro/contas-a-receber", endpoint="fin_contas_receber")
    @admin
    def contas_receber():
        return tela_contas("receber")

    def tela_contas(pagina):
        tipo, titulo_aberto, titulo_baixado, quem = PAGINAS[pagina]
        visao = "baixadas" if request.args.get("visao") == "baixadas" else "aberto"
        de, ate = data_iso(request.args.get("de")), data_iso(request.args.get("ate"))
        busca = (request.args.get("busca") or "").strip()
        sql = "SELECT * FROM fin_transactions WHERE type=? AND status " + ("='Efetivado'" if visao == "baixadas" else "IN ('Aguardando Pagamento','Previsto')")
        params = [tipo]
        if de:
            sql += " AND due_date>=?"; params.append(de)
        if ate:
            sql += " AND due_date<=?"; params.append(ate)
        for palavra in busca.split():
            sql += " AND (party_name LIKE ? OR document_no LIKE ? OR tax_id LIKE ? OR category LIKE ? OR notes LIKE ?)"
            params += [f"%{palavra}%"] * 5
        sql += " ORDER BY due_date" + (" DESC" if visao == "baixadas" else "") + ", id LIMIT 2000"
        conn = db()
        rows = conn.execute(sql, params).fetchall()
        lista_canais = canais(conn)
        editar = None
        if request.args.get("editar", type=int):
            editar = conn.execute("SELECT * FROM fin_transactions WHERE id=? AND type=?", (request.args.get("editar", type=int), tipo)).fetchone()
        conn.close()
        hoje = date.today().isoformat()
        return render_template("financeiro/contas.html", pagina=pagina, tipo=tipo, visao=visao, quem=quem, rows=rows,
                               titulo=titulo_baixado if visao == "baixadas" else titulo_aberto, titulo_aberto=titulo_aberto,
                               titulo_baixado=titulo_baixado, canais=lista_canais, nomes_canais={c["id"]: c["name"] for c in lista_canais},
                               de=de, ate=ate, busca=busca, editar=editar, hoje=hoje, status_opcoes=STATUS,
                               total=round(sum(float(r["amount"] or 0) for r in rows), 2),
                               vencidas=sum(1 for r in rows if visao == "aberto" and (r["due_date"] or "") < hoje))

    @app.route("/financeiro/lancamento", methods=["POST"], endpoint="fin_lancamento_novo")
    @admin
    def lancamento_novo():
        try:
            dados = lancamento_do_form(request.form)
        except ValueError as e:
            flash(str(e), "warning")
            return voltar("fin_contas_pagar")
        conn = db()
        cols = list(dados) + ["source", "created_at", "created_by"]
        cur = conn.execute(f"INSERT INTO fin_transactions({','.join(cols)}) VALUES({','.join('?' for _ in cols)})",
                           list(dados.values()) + ["Lançamento manual", now(), usuario_nome()])
        conn.commit(); conn.close()
        log_event("Financeiro: lançamento criado", {"id": cur.lastrowid, **dados})
        flash("Lançamento salvo.", "success")
        return voltar("fin_contas_pagar")

    @app.route("/financeiro/lancamento/<int:tid>/editar", methods=["POST"], endpoint="fin_lancamento_editar")
    @admin
    def lancamento_editar(tid):
        conn = db()
        antes = conn.execute("SELECT * FROM fin_transactions WHERE id=?", (tid,)).fetchone()
        if not antes:
            conn.close(); abort(404)
        try:
            dados = lancamento_do_form(request.form)
        except ValueError as e:
            conn.close(); flash(str(e), "warning")
            return voltar("fin_contas_pagar")
        conn.execute(f"UPDATE fin_transactions SET {','.join(k + '=?' for k in dados)}, updated_at=?, updated_by=? WHERE id=?",
                     list(dados.values()) + [now(), usuario_nome(), tid])
        conn.commit(); conn.close()
        log_event("Financeiro: lançamento alterado", {"id": tid, "antes": dict(antes), "depois": dados})
        flash("Lançamento alterado.", "success")
        return voltar("fin_contas_pagar")

    @app.route("/financeiro/lancamento/<int:tid>/baixar", methods=["POST"], endpoint="fin_lancamento_baixar")
    @admin
    def lancamento_baixar(tid):
        conn = db()
        t = conn.execute("SELECT * FROM fin_transactions WHERE id=?", (tid,)).fetchone()
        if not t:
            conn.close(); abort(404)
        if t["status"] not in ABERTOS:
            conn.close(); flash("Este lançamento já está baixado.", "warning")
            return voltar("fin_contas_pagar")
        canal = request.form.get("channel_id", type=int) or t["channel_id"]
        data_pg = data_iso(request.form.get("data")) or t["due_date"]
        notas = t["notes"] or ""
        if data_pg != t["due_date"]:
            notas = (notas + f" | Vencimento original {data_iso(t['due_date']) and t['due_date'][8:10] + '/' + t['due_date'][5:7] + '/' + t['due_date'][:4]}").strip(" |")
        # A data da baixa passa a ser a data do lançamento no fluxo de caixa (realizado).
        conn.execute("UPDATE fin_transactions SET status='Efetivado', channel_id=?, due_date=?, notes=?, updated_at=?, updated_by=? WHERE id=?",
                     (canal, data_pg, notas, now(), usuario_nome(), tid))
        conn.commit(); conn.close()
        log_event("Financeiro: baixa", {"id": tid, "canal": canal, "data": data_pg, "vencimento_original": t["due_date"],
                                        "valor": t["amount"], "favorecido": t["party_name"]})
        flash(("Pagamento" if t["type"] == "Despesa" else "Recebimento") + " baixado.", "success")
        return voltar("fin_contas_pagar")

    @app.route("/financeiro/lancamento/<int:tid>/estornar", methods=["POST"], endpoint="fin_lancamento_estornar")
    @admin
    def lancamento_estornar(tid):
        conn = db()
        t = conn.execute("SELECT * FROM fin_transactions WHERE id=?", (tid,)).fetchone()
        if not t or t["status"] != "Efetivado":
            conn.close(); flash("Só é possível estornar um lançamento baixado.", "warning")
            return voltar("fin_contas_pagar")
        conn.execute("UPDATE fin_transactions SET status='Aguardando Pagamento', updated_at=?, updated_by=? WHERE id=?",
                     (now(), usuario_nome(), tid))
        conn.commit(); conn.close()
        log_event("Financeiro: estorno da baixa", {"id": tid, "lancamento": dict(t)})
        flash("Baixa estornada: o lançamento voltou para em aberto.", "success")
        return voltar("fin_contas_pagar")

    @app.route("/financeiro/lancamento/<int:tid>/excluir", methods=["POST"], endpoint="fin_lancamento_excluir")
    @admin
    def lancamento_excluir(tid):
        conn = db()
        t = conn.execute("SELECT * FROM fin_transactions WHERE id=?", (tid,)).fetchone()
        if not t:
            conn.close(); abort(404)
        conn.execute("DELETE FROM fin_transactions WHERE id=?", (tid,))
        conn.commit(); conn.close()
        log_event("Financeiro: lançamento excluído", {"motivo": request.form.get("motivo", "").strip(), "lancamento": dict(t)})
        flash("Lançamento excluído (registrado no Log).", "success")
        return voltar("fin_contas_pagar")

    @app.route("/financeiro/fluxo-de-caixa", endpoint="fin_fluxo_caixa")
    @admin
    def fluxo_caixa():
        de, ate = data_iso(request.args.get("de")), data_iso(request.args.get("ate"))
        sql = "SELECT * FROM fin_transactions WHERE status<>'Cancelado' AND COALESCE(due_date,'')<>''"
        params = []
        if de:
            sql += " AND due_date>=?"; params.append(de)
        if ate:
            sql += " AND due_date<=?"; params.append(ate)
        conn = db()
        rows = [dict(r) for r in conn.execute(sql + " ORDER BY due_date, id", params).fetchall()]
        abertura = saldo_inicial(conn, de)
        lista_canais = canais(conn, todos=True)
        conn.close()
        nomes = {c["id"]: c["name"] for c in lista_canais}
        saldo = abertura
        for t in rows:
            if t["status"] == "Efetivado":
                saldo = round(saldo + (1 if t["type"] == "Receita" else -1) * float(t["amount"] or 0), 2)
            t["saldo"] = saldo
            t["canal"] = nomes.get(t["channel_id"], "")
        realizado = [t for t in rows if t["status"] == "Efetivado"]
        return render_template("financeiro/fluxo_caixa.html", rows=rows, semanas=fluxo_semanal(rows, abertura), abertura=abertura,
                               de=de, ate=ate, canais=lista_canais, saldo_final=saldo,
                               entradas=round(sum(t["amount"] for t in realizado if t["type"] == "Receita"), 2),
                               saidas=round(sum(t["amount"] for t in realizado if t["type"] == "Despesa"), 2))

    @app.route("/financeiro/canais", methods=["POST"], endpoint="fin_canais")
    @admin
    def salvar_canal():
        nome = (request.form.get("name") or "").strip()[:80]
        cid = request.form.get("id", type=int)
        saldo = valor(request.form.get("opening_balance"))
        ativo = 0 if request.form.get("active") == "0" else 1
        conn = db()
        try:
            if cid:
                conn.execute("UPDATE fin_canais SET opening_balance=?, active=? WHERE id=?", (saldo, ativo, cid))
            elif nome:
                conn.execute("INSERT INTO fin_canais(name,opening_balance,active,created_at) VALUES(?,?,1,?)", (nome, saldo, now()))
            else:
                raise ValueError("Informe o nome do canal.")
            conn.commit()
        except Exception as e:
            conn.close(); flash(f"Canal não salvo: {e}", "warning")
            return redirect(url_for("fin_fluxo_caixa"))
        conn.close()
        log_event("Financeiro: canal financeiro salvo", {"id": cid, "nome": nome, "saldo_inicial": saldo, "ativo": ativo})
        flash("Canal financeiro salvo.", "success")
        return redirect(url_for("fin_fluxo_caixa"))

    @app.route("/financeiro/notas-sefaz", endpoint="fin_notas_sefaz")
    @admin
    def notas_sefaz():
        busca = (request.args.get("busca") or "").strip()
        sql = "SELECT id,tipo,chave,nome_emitente,documento_emitente,valor_total,data_emissao,situacao,manifestacao,raw_json,xml IS NOT NULL tem_xml FROM fin_nf_recebidas WHERE 1=1"
        params = []
        for palavra in busca.split():
            sql += " AND (nome_emitente LIKE ? OR documento_emitente LIKE ? OR chave LIKE ?)"
            params += [f"%{palavra}%"] * 3
        conn = db()
        notas = []
        for r in conn.execute(sql + " ORDER BY data_emissao DESC, id DESC LIMIT 1000", params).fetchall():
            n = dict(r)
            try:
                raw = json.loads(n.pop("raw_json") or "{}")
            except ValueError:
                raw = {}
            n["numero"] = raw.get("numero") or (n["chave"][25:34].lstrip("0") if n["tipo"] == "nfe" and len(n["chave"]) == 44 else "")
            n["transporte"] = bool(raw.get("transporte"))
            conta = conn.execute("SELECT id,type,status FROM fin_transactions WHERE nf_chave=?", (n["chave"],)).fetchone()
            n["conta"] = dict(conta) if conta else None
            notas.append(n)
        conn.close()
        pfx_ok = bool(get_setting("cert_pfx"))
        job = request.args.get("job") or ""
        return render_template("financeiro/notas_sefaz.html", notas=notas, busca=busca, job=job if job in JOBS else "",
                               empresa=empresa(), ambiente=dfe_ambiente(), uf=dfe_uf_code(),
                               certificado={"cadastrado": pfx_ok, "arquivo": get_setting("cert_arquivo"), "validade": get_setting("cert_validade")},
                               ultima=get_setting("dfe_ultima_captura"), hoje=date.today().isoformat(),
                               proxima=get_setting(f"dfe_nfe_proxima_{empresa()['cnpj']}"),
                               pendentes=sum(1 for n in notas if n["tipo"] == "nfe" and not n["tem_xml"] and not n["manifestacao"] and n["situacao"] != "cancelada"))

    @app.route("/financeiro/notas-sefaz/certificado", methods=["POST"], endpoint="fin_certificado")
    @master
    def certificado():
        arquivo = request.files.get("arquivo")
        senha = request.form.get("senha", "")
        pfx = arquivo.read() if arquivo else b""
        if not pfx:
            flash("Escolha o arquivo .pfx do certificado A1.", "warning")
            return redirect(url_for("fin_notas_sefaz"))
        try:
            validade = validade_certificado(pfx, senha.encode())
            ssl_context_certificado(pfx, senha.encode())
        except Exception:
            flash("Não foi possível abrir o certificado com essa senha.", "danger")
            return redirect(url_for("fin_notas_sefaz"))
        set_setting("cert_pfx", _loja["encrypt"](base64.b64encode(pfx).decode()))
        set_setting("cert_senha", _loja["encrypt"](senha) if senha else "")
        set_setting("cert_arquivo", os.path.basename(arquivo.filename or "certificado.pfx")[:120])
        set_setting("cert_validade", validade)
        log_event("Financeiro: certificado A1 cadastrado", {"arquivo": arquivo.filename, "validade": validade})
        flash(f"Certificado A1 salvo (válido até {validade[8:10]}/{validade[5:7]}/{validade[:4]})." if validade else "Certificado A1 salvo.", "success")
        return redirect(url_for("fin_notas_sefaz"))

    @app.route("/financeiro/notas-sefaz/buscar", methods=["POST"], endpoint="fin_notas_buscar")
    @admin
    def notas_buscar():
        if not get_setting("cert_pfx"):
            flash("Cadastre o certificado digital A1 da empresa antes de buscar notas.", "warning")
            return redirect(url_for("fin_notas_sefaz"))
        if not own_cnpjs():
            flash("Cadastre o CNPJ da empresa em Configurações antes de buscar notas.", "warning")
            return redirect(url_for("fin_notas_sefaz"))
        user = usuario_nome()
        job = busca_iniciar(user, lambda andamento: captura_direta(user, andamento))
        return redirect(url_for("fin_notas_sefaz", job=job))

    @app.route("/financeiro/notas-sefaz/busca/<job>", endpoint="fin_notas_busca_status")
    @admin
    def notas_busca_status(job):
        j = JOBS.get(job)
        if not j:
            return jsonify({"fim": True, "mensagem": "Busca não encontrada (o servidor pode ter reiniciado). As notas que já tinham chegado ficaram guardadas."})
        if not j["fim"]:
            return jsonify({"fim": False, "passo": j["andamento"].get("passo", "")})
        res = j["res"] or {}
        return jsonify({"fim": True, "erro": bool(res.get("error")), "mensagem": res.get("error") or resumo_busca(res)})

    @app.route("/financeiro/notas-sefaz/por-chave", methods=["POST"], endpoint="fin_notas_por_chave")
    @admin
    def notas_por_chave():
        try:
            tot = nf_buscar_por_chave(request.form.get("chave"), usuario_nome())
            flash("Nota trazida pela chave. " + resumo_busca(tot), "success")
        except FiscalServiceError as e:
            flash(str(e), "warning")
        return redirect(url_for("fin_notas_sefaz"))

    @app.route("/financeiro/notas-sefaz/manifestar", methods=["POST"], endpoint="fin_notas_manifestar")
    @admin
    def notas_manifestar():
        chaves = [digits(c) for c in request.form.getlist("chave") if len(digits(c)) == 44]
        tipo = request.form.get("tipo") or "ciencia"
        if not chaves:
            flash("Marque ao menos uma NF-e.", "warning")
            return redirect(url_for("fin_notas_sefaz"))
        try:
            res = nf_manifestar_direto(chaves, tipo, request.form.get("justificativa", ""), usuario_nome())
        except FiscalServiceError as e:
            flash(str(e), "danger")
            return redirect(url_for("fin_notas_sefaz"))
        ok = [k for k, v in res.items() if v["ok"]]
        recusadas = [f"{k[-8:]}: {v['status']} {v['reason']}" for k, v in res.items() if not v["ok"]]
        flash(f"Manifestação aceita em {len(ok)} nota(s)." + (" Recusadas: " + "; ".join(recusadas) if recusadas else ""),
              "success" if not recusadas else "warning")
        return redirect(url_for("fin_notas_sefaz"))

    @app.route("/financeiro/notas-sefaz/importar", methods=["POST"], endpoint="fin_notas_importar")
    @admin
    def notas_importar():
        msgs, erros = [], []
        for arq in request.files.getlist("arquivos"):
            if not arq or not arq.filename:
                continue
            try:
                tot = nf_importar_xml(arq.read(), arq.filename, usuario_nome())
                msgs.append(f"{arq.filename}: " + ("guardada" if tot["guardadas"] else "já existia") +
                            (", conta lançada" if tot["contas_criadas"] else ""))
            except FiscalServiceError as e:
                erros.append(str(e))
        if msgs:
            flash("; ".join(msgs) + ".", "success")
        if erros:
            flash("; ".join(erros), "warning")
        if not msgs and not erros:
            flash("Escolha um ou mais arquivos XML.", "warning")
        return redirect(url_for("fin_notas_sefaz"))

    @app.route("/financeiro/notas-sefaz/<int:nid>/xml", endpoint="fin_nota_xml")
    @admin
    def nota_xml(nid):
        conn = db()
        n = conn.execute("SELECT chave, xml FROM fin_nf_recebidas WHERE id=?", (nid,)).fetchone()
        conn.close()
        if not n or not n["xml"]:
            abort(404)
        import io
        return send_file(io.BytesIO(n["xml"]), mimetype="application/xml", as_attachment=True, download_name=f"{n['chave']}.xml")
