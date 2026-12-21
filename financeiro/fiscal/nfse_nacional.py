"""NFS-e Nacional, direto no Ambiente de Dados Nacional (ADN) e na SEFIN, com o certificado A1.

  - Distribuição: GET {ADN}/DFe/{NSU}?cnpjConsulta=...&lote=true devolve, a partir do NSU
    informado, as NFS-e e eventos em que a empresa é parte (emitente, tomador ou intermediário).
  - Por chave: GET {SEFIN}/nfse/{chave} devolve a NFS-e (mesma rota de fetch_nfse_xml_by_key
    no server.py).
Os XMLs vêm em base64 + gzip. Só consulta: nada aqui emite ou cancela nota.
"""
import base64
import gzip
import json

from financeiro.fiscal.fiscal_http import FiscalServiceError, Transport, urllib_transport

ADN_URLS = {
    "producao": "https://adn.nfse.gov.br/contribuintes",
    "homologacao": "https://adn.producaorestrita.nfse.gov.br/contribuintes",
}
SEFIN_URLS = {
    "producao": "https://sefin.nfse.gov.br/SefinNacional",
    "homologacao": "https://sefin.producaorestrita.nfse.gov.br/SefinNacional",
}


def _get(payload: dict, *names):
    lowered = {str(k).lower(): v for k, v in payload.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return None


def _unpack(encoded: str) -> bytes:
    raw = base64.b64decode(encoded)
    try:
        return gzip.decompress(raw)
    except OSError:
        return raw


def _json(status: int, raw: bytes, service: str) -> dict:
    try:
        payload = json.loads(raw or b"{}")
    except ValueError as error:
        raise FiscalServiceError(f"{service} devolveu uma resposta que não é JSON (HTTP {status}).", status=status) from error
    if not isinstance(payload, dict):
        raise FiscalServiceError(f"{service} devolveu uma resposta inesperada.", status=status)
    return payload


def parse_distribution(payload: dict) -> dict:
    documents = []
    for item in _get(payload, "LoteDFe") or []:
        if not isinstance(item, dict):
            continue
        encoded = _get(item, "ArquivoXml")
        documents.append({
            "nsu": str(_get(item, "NSU") or ""),
            "access_key": str(_get(item, "ChaveAcesso") or ""),
            "type": str(_get(item, "TipoDocumento") or "").upper(),
            "xml": _unpack(encoded) if encoded else b"",
        })
    errors = [str(_get(e, "Descricao", "Mensagem") or e) if isinstance(e, dict) else str(e) for e in _get(payload, "Erros") or []]
    return {"status": str(_get(payload, "StatusProcessamento") or ""), "documents": documents, "errors": errors}


def distribution(context, cnpj: str, environment: str, nsu: int, *, transport: Transport = urllib_transport) -> dict:
    url = f"{ADN_URLS[environment]}/DFe/{nsu}?cnpjConsulta={cnpj}&lote=true"
    status, raw = transport("GET", url, None, {"Accept": "application/json"}, context)
    if status == 404:
        # O ADN responde 404 quando não há documento depois desse NSU.
        return {"status": "NENHUM_DOCUMENTO_LOCALIZADO", "documents": [], "errors": []}
    payload = _json(status, raw, "O Ambiente Nacional da NFS-e")
    if status >= 400:
        detail = "; ".join(parse_distribution(payload)["errors"]) or f"HTTP {status}"
        raise FiscalServiceError(f"O Ambiente Nacional da NFS-e recusou a consulta: {detail}.", status=status)
    return parse_distribution(payload)


def by_key(context, access_key: str, environment: str, *, transport: Transport = urllib_transport) -> bytes:
    status, raw = transport("GET", f"{SEFIN_URLS[environment]}/nfse/{access_key}", None, {"Accept": "application/json"}, context)
    if status == 403:
        raise FiscalServiceError("A empresa não é parte desta NFS-e.", status=403)
    if status == 404:
        raise FiscalServiceError("NFS-e não encontrada no Ambiente Nacional.", status=404)
    payload = _json(status, raw, "A SEFIN Nacional")
    encoded = _get(payload, "nfseXmlGZipB64")
    if status >= 400 or not encoded:
        raise FiscalServiceError(f"A SEFIN Nacional não devolveu o XML (HTTP {status}).", status=status)
    return _unpack(encoded)


def municipality_joined(context, ibge_code: str, environment: str, *, transport: Transport = urllib_transport) -> bool | None:
    """O município aderiu à NFS-e Nacional? (GET {SEFIN}/parametros_municipais/{código}/convenio)

    True/False quando a SEFIN responde; None quando não dá para saber (o chamador decide).
    Município conveniado manda as notas para o Ambiente Nacional, então não precisa de
    consulta na prefeitura.
    """
    try:
        status, raw = transport(
            "GET", f"{SEFIN_URLS[environment]}/parametros_municipais/{ibge_code}/convenio",
            None, {"Accept": "application/json"}, context,
        )
    except FiscalServiceError:
        return None
    if status == 404:
        return False
    if status >= 400:
        return None
    try:
        payload = json.loads(raw or b"{}")
    except ValueError:
        return None
    convenio = _get(payload, "parametrosConvenio") if isinstance(payload, dict) else None
    source = convenio if isinstance(convenio, dict) else payload if isinstance(payload, dict) else {}
    joined = _get(source, "aderenteAmbienteNacional", "aderente", "conveniado")
    if joined is None:
        return None
    return str(joined).strip().lower() in ("1", "true", "sim", "s")
