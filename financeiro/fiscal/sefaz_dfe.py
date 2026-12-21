"""Distribuição de DF-e da SEFAZ (NFeDistribuicaoDFe, NT 2014.002): NF-e emitidas contra o CNPJ.

Fala direto com o Ambiente Nacional da NF-e usando o certificado A1 da empresa, sem
intermediário. Só consulta: nada aqui envia evento ou manifestação.

Regras do serviço que o chamador precisa respeitar:
  - a consulta por NSU devolve até 50 documentos por vez; repete-se até ultNSU == maxNSU;
  - cStat 137 (nenhum documento) ou 656 (consumo indevido) obrigam a esperar 1 hora antes
    de consultar de novo, sob pena de bloqueio;
  - enquanto a empresa não manifestar a "Ciência da Operação", a SEFAZ entrega só o resumo
    (resNFe); o XML completo (procNFe) vem depois da manifestação.
"""
import base64
import gzip
from xml.etree import ElementTree as ET

from financeiro.fiscal.fiscal_http import FiscalServiceError, Transport, urllib_transport

URLS = {
    "producao": "https://www1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx",
    "homologacao": "https://hom1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx",
}
WSDL_NS = "http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe"
NFE_NS = "http://www.portalfiscal.inf.br/nfe"
SOAP_ACTION = f"{WSDL_NS}/nfeDistDFeInteresse"
NO_DOCUMENTS = "137"
DOCUMENTS_FOUND = "138"
TOO_MANY_REQUESTS = "656"


def _local(el) -> str:
    return el.tag.split("}")[-1] if isinstance(el.tag, str) else ""


def build_envelope(cnpj: str, uf_code: str, environment: str, *, ult_nsu: str | None = None, access_key: str | None = None) -> bytes:
    tp_amb = "1" if environment == "producao" else "2"
    if access_key:
        query = f"<consChNFe><chNFe>{access_key}</chNFe></consChNFe>"
    else:
        query = f"<distNSU><ultNSU>{int(ult_nsu or 0):015d}</ultNSU></distNSU>"
    body = (
        f'<distDFeInt xmlns="{NFE_NS}" versao="1.01"><tpAmb>{tp_amb}</tpAmb>'
        f"<cUFAutor>{uf_code}</cUFAutor><CNPJ>{cnpj}</CNPJ>{query}</distDFeInt>"
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>'
        f'<nfeDistDFeInteresse xmlns="{WSDL_NS}"><nfeDadosMsg>{body}</nfeDadosMsg></nfeDistDFeInteresse>'
        "</soap12:Body></soap12:Envelope>"
    ).encode("utf-8")


def parse_response(raw: bytes) -> dict:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as error:
        raise FiscalServiceError(f"A SEFAZ devolveu uma resposta que não é XML ({error}).") from error
    ret = next((el for el in root.iter() if _local(el) == "retDistDFeInt"), None)
    if ret is None:
        fault = next((el.text for el in root.iter() if _local(el) in ("Text", "faultstring") and el.text), "")
        raise FiscalServiceError(f"A SEFAZ não devolveu retDistDFeInt. {fault}".strip())

    def text(name):
        el = next((x for x in ret if _local(x) == name), None)
        return (el.text or "").strip() if el is not None else ""

    documents = []
    for doc in (el for el in ret.iter() if _local(el) == "docZip"):
        content = base64.b64decode(doc.text or "")
        try:
            content = gzip.decompress(content)
        except OSError:
            pass
        documents.append({"nsu": doc.get("NSU", ""), "schema": doc.get("schema", ""), "xml": content})
    return {
        "status": text("cStat"),
        "reason": text("xMotivo"),
        "ult_nsu": text("ultNSU"),
        "max_nsu": text("maxNSU"),
        "documents": documents,
    }


def summary_from_resnfe(blob: bytes) -> dict:
    """Resumo (resNFe) de uma NF-e ainda não manifestada."""
    root = ET.fromstring(blob)

    def text(name):
        el = next((x for x in root.iter() if _local(x) == name), None)
        return (el.text or "").strip() if el is not None and el.text else ""

    return {
        "kind": "NF-e",
        "access_key": text("chNFe"),
        "issuer_tax_id": text("CNPJ") or text("CPF"),
        "issuer_name": text("xNome"),
        "issue_date": text("dhEmi")[:10],
        "amount": float(text("vNF") or 0),
        "situation": {"1": "Autorizada", "2": "Denegada", "3": "Cancelada"}.get(text("cSitNFe"), text("cSitNFe")),
    }


def query(
    context,
    cnpj: str,
    uf_code: str,
    environment: str,
    *,
    ult_nsu: str | None = None,
    access_key: str | None = None,
    transport: Transport = urllib_transport,
) -> dict:
    headers = {"Content-Type": f'application/soap+xml; charset=utf-8; action="{SOAP_ACTION}"'}
    envelope = build_envelope(cnpj, uf_code, environment, ult_nsu=ult_nsu, access_key=access_key)
    status, raw = transport("POST", URLS[environment], envelope, headers, context)
    if status >= 400 and b"retDistDFeInt" not in raw:
        raise FiscalServiceError(f"A SEFAZ respondeu HTTP {status}.", status=status)
    return parse_response(raw)
