"""Manifestação do destinatário na NF-e, enviada ao Ambiente Nacional (NFeRecepcaoEvento4).

A Ciência da Operação (210210) só declara que a empresa tomou conhecimento da nota; não
confirma nem recusa a operação. É o que faz a SEFAZ liberar o XML completo (procNFe) na
Distribuição DF-e. Os outros eventos (210200 confirmação, 210220 desconhecimento, 210240
operação não realizada) são a resposta final do destinatário. Todos são eventos oficiais,
registrados na nota e sem como desfazer, por isso só são enviados quando alguém pede.

O evento é assinado com o certificado A1 (XMLDSig envelopado, RSA-SHA1, C14N 1.0, como pede o
Manual de Orientação do Contribuinte). O XML é montado já na forma canônica (sem espaços,
atributos em ordem, namespace declarado no próprio elemento assinado), então o texto que vai
para o resumo SHA-1 é exatamente o que a SEFAZ recalcula.
"""
import base64
import hashlib
from datetime import datetime
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import pkcs12

from financeiro.fiscal.fiscal_http import FiscalServiceError, Transport, urllib_transport

URLS = {
    "producao": "https://www.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx",
    "homologacao": "https://hom1.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx",
}
WSDL_NS = "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4"
NFE_NS = "http://www.portalfiscal.inf.br/nfe"
DSIG_NS = "http://www.w3.org/2000/09/xmldsig#"
C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
CIENCIA = "210210"
CONFIRMACAO = "210200"
DESCONHECIMENTO = "210220"
NAO_REALIZADA = "210240"
# Texto de descEvento exigido pelo leiaute (sem acento, exatamente assim).
DESCRICOES = {
    CONFIRMACAO: "Confirmacao da Operacao",
    CIENCIA: "Ciencia da Operacao",
    DESCONHECIMENTO: "Desconhecimento da Operacao",
    NAO_REALIZADA: "Operacao nao Realizada",
}
AMBIENTE_NACIONAL = "91"
MAX_EVENTS_PER_BATCH = 20
# 135 = evento registrado; 136 = registrado sem vínculo; 573 = já registrado antes (duplicidade).
ACCEPTED = {"135", "136", "573"}


def _local(el) -> str:
    return el.tag.split("}")[-1] if isinstance(el.tag, str) else ""


def _load_key(pfx: bytes, password: bytes):
    key, cert, _ = pkcs12.load_key_and_certificates(pfx, password or None)
    if key is None or cert is None:
        raise FiscalServiceError("O certificado A1 não tem a chave privada.")
    return key, base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def event_id(access_key: str, sequence: int = 1, event_type: str = CIENCIA) -> str:
    return f"ID{event_type}{access_key}{sequence:02d}"


def build_event(
    access_key: str,
    cnpj: str,
    environment: str,
    pfx: bytes,
    password: bytes,
    *,
    when: datetime | None = None,
    event_type: str = CIENCIA,
    justification: str = "",
) -> str:
    """<evento> assinado, pronto para entrar no lote."""
    if event_type not in DESCRICOES:
        raise FiscalServiceError(f"Evento de manifestação desconhecido: {event_type}.")
    justification = " ".join((justification or "").split())
    if event_type == NAO_REALIZADA and not 15 <= len(justification) <= 255:
        raise FiscalServiceError('Para "Operação não realizada" a justificativa deve ter entre 15 e 255 caracteres.')
    when = when or datetime.now(ZoneInfo("America/Sao_Paulo"))
    tp_amb = "1" if environment == "producao" else "2"
    identifier = event_id(access_key, event_type=event_type)
    detail = f"<descEvento>{DESCRICOES[event_type]}</descEvento>"
    if event_type == NAO_REALIZADA:
        detail += f"<xJust>{escape(justification)}</xJust>"
    info = (
        f'<infEvento xmlns="{NFE_NS}" Id="{identifier}">'
        f"<cOrgao>{AMBIENTE_NACIONAL}</cOrgao><tpAmb>{tp_amb}</tpAmb><CNPJ>{cnpj}</CNPJ>"
        f"<chNFe>{access_key}</chNFe><dhEvento>{when.isoformat(timespec='seconds')}</dhEvento>"
        f"<tpEvento>{event_type}</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento>"
        f'<detEvento versao="1.00">{detail}</detEvento>'
        "</infEvento>"
    )
    digest = base64.b64encode(hashlib.sha1(info.encode("utf-8")).digest()).decode()
    signed_info = (
        f'<SignedInfo xmlns="{DSIG_NS}">'
        f'<CanonicalizationMethod Algorithm="{C14N}"></CanonicalizationMethod>'
        '<SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"></SignatureMethod>'
        f'<Reference URI="#{identifier}"><Transforms>'
        '<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform>'
        f'<Transform Algorithm="{C14N}"></Transform></Transforms>'
        '<DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></DigestMethod>'
        f"<DigestValue>{digest}</DigestValue></Reference></SignedInfo>"
    )
    key, certificate = _load_key(pfx, password)
    signature = base64.b64encode(key.sign(signed_info.encode("utf-8"), padding.PKCS1v15(), hashes.SHA1())).decode()
    # Dentro de <evento xmlns=NFE_NS> o infEvento herda o namespace, então a declaração
    # repetida some do texto final sem mudar a forma canônica.
    info_inline = info.replace(f' xmlns="{NFE_NS}"', "", 1)
    signed_info_inline = signed_info.replace(f' xmlns="{DSIG_NS}"', "", 1)
    return (
        f'<evento xmlns="{NFE_NS}" versao="1.00">{info_inline}'
        f'<Signature xmlns="{DSIG_NS}">{signed_info_inline}'
        f"<SignatureValue>{signature}</SignatureValue>"
        f"<KeyInfo><X509Data><X509Certificate>{certificate}</X509Certificate></X509Data></KeyInfo>"
        "</Signature></evento>"
    )


def build_envelope(events: list[str], batch_id: str) -> bytes:
    body = (
        f'<envEvento xmlns="{NFE_NS}" versao="1.00"><idLote>{batch_id}</idLote>'
        + "".join(events)
        + "</envEvento>"
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>'
        f'<nfeDadosMsg xmlns="{WSDL_NS}">{body}</nfeDadosMsg>'
        "</soap12:Body></soap12:Envelope>"
    ).encode("utf-8")


def parse_response(raw: bytes) -> dict:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as error:
        raise FiscalServiceError(f"A SEFAZ devolveu uma resposta que não é XML ({error}).") from error
    ret = next((el for el in root.iter() if _local(el) == "retEnvEvento"), None)
    if ret is None:
        raise FiscalServiceError("A SEFAZ não devolveu retEnvEvento.")

    def text(parent, name):
        el = next((x for x in parent.iter() if _local(x) == name), None)
        return (el.text or "").strip() if el is not None and el.text else ""

    results = {}
    for item in (el for el in ret.iter() if _local(el) == "retEvento"):
        key = text(item, "chNFe")
        results[key] = {"status": text(item, "cStat"), "reason": text(item, "xMotivo"), "protocol": text(item, "nProt")}
    return {"status": text(ret, "cStat"), "reason": text(ret, "xMotivo"), "events": results}


def send_ciencia(
    context,
    access_keys: list[str],
    cnpj: str,
    environment: str,
    pfx: bytes,
    password: bytes,
    *,
    transport: Transport = urllib_transport,
) -> dict:
    """Envia a ciência em lotes de até 20 notas. Devolve {chave: {status, reason, protocol}}."""
    return send_events(context, access_keys, cnpj, environment, pfx, password, transport=transport)


def send_events(
    context,
    access_keys: list[str],
    cnpj: str,
    environment: str,
    pfx: bytes,
    password: bytes,
    *,
    event_type: str = CIENCIA,
    justification: str = "",
    transport: Transport = urllib_transport,
) -> dict:
    """Envia o evento em lotes de até 20 notas. Devolve {chave: {status, reason, protocol}}."""
    results = {}
    for start in range(0, len(access_keys), MAX_EVENTS_PER_BATCH):
        batch = access_keys[start:start + MAX_EVENTS_PER_BATCH]
        events = [
            build_event(key, cnpj, environment, pfx, password, event_type=event_type, justification=justification)
            for key in batch
        ]
        # idLote: até 15 dígitos, único por envio.
        batch_id = datetime.now().strftime("%Y%m%d%H%M%S") + str(start // MAX_EVENTS_PER_BATCH % 10)
        headers = {"Content-Type": f'application/soap+xml; charset=utf-8; action="{WSDL_NS}/nfeRecepcaoEvento"'}
        status, raw = transport("POST", URLS[environment], build_envelope(events, batch_id), headers, context)
        if status >= 400 and b"retEnvEvento" not in raw:
            raise FiscalServiceError(f"A SEFAZ respondeu HTTP {status} ao evento.", status=status)
        response = parse_response(raw)
        if response["status"] != "128":
            raise FiscalServiceError(f"SEFAZ {response['status']}: {response['reason']}")
        results.update(response["events"])
    return results
