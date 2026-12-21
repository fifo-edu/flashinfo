"""Consulta da situação de uma NF-e (modelo 55) ou NFC-e (modelo 65) pela chave (NFeConsultaProtocolo4).

Usada no balcão (F5 e ENVIO) para conferir a nota que o cliente traz. Vale para nota de qualquer
emitente, mas a SEFAZ só devolve a situação (autorizada, cancelada, denegada), o protocolo e a data
de autorização: valor e itens de nota de terceiros não saem por webservice. O resto vem da própria
chave (UF, mês de emissão, CNPJ do emitente, modelo, série e número).

O autorizador depende da UF (dois primeiros dígitos da chave) e do modelo. Tabela de URLs e de
autorizadores conferida com nfephp-org/sped-nfe (storage/wsnfe_4.00_mod55/65.xml e autorizadores.json).
"""
from xml.etree import ElementTree as ET

from financeiro.fiscal.fiscal_http import FiscalServiceError, Transport, urllib_transport

WSDL_NS = "http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4"
NFE_NS = "http://www.portalfiscal.inf.br/nfe"
SOAP_ACTION = f"{WSDL_NS}/nfeConsultaNF"

UF_SIGLA = {"11": "RO", "12": "AC", "13": "AM", "14": "RR", "15": "PA", "16": "AP", "17": "TO", "21": "MA",
            "22": "PI", "23": "CE", "24": "RN", "25": "PB", "26": "PE", "27": "AL", "28": "SE", "29": "BA",
            "31": "MG", "32": "ES", "33": "RJ", "35": "SP", "41": "PR", "42": "SC", "43": "RS", "50": "MS",
            "51": "MT", "52": "GO", "53": "DF"}

PROPRIOS_55 = {"AM", "BA", "GO", "MG", "MS", "MT", "PE", "PR", "RS", "SP"}
PROPRIOS_65 = {"AM", "GO", "MG", "MS", "MT", "PR", "RS", "SP"}
URLS = {
    "55": {
        "AM": "https://nfe.sefaz.am.gov.br/services2/services/NfeConsulta4",
        "BA": "https://nfe.sefaz.ba.gov.br/webservices/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx",
        "GO": "https://nfe.sefaz.go.gov.br/nfe/services/NFeConsultaProtocolo4",
        "MG": "https://nfe.fazenda.mg.gov.br/nfe2/services/NFeConsultaProtocolo4",
        "MS": "https://nfe.sefaz.ms.gov.br/ws/NFeConsultaProtocolo4",
        "MT": "https://nfe.sefaz.mt.gov.br/nfews/v2/services/NfeConsulta4",
        "PE": "https://nfe.sefaz.pe.gov.br/nfe-service/services/NFeConsultaProtocolo4",
        "PR": "https://nfe.sefa.pr.gov.br/nfe/NFeConsultaProtocolo4",
        "RS": "https://nfe.sefazrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx",
        "SP": "https://nfe.fazenda.sp.gov.br/ws/nfeconsultaprotocolo4.asmx",
        "SVAN": "https://www.sefazvirtual.fazenda.gov.br/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx",
        "SVRS": "https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx",
    },
    "65": {
        "AM": "https://nfce.sefaz.am.gov.br/nfce-services/services/NfeConsulta4",
        "GO": "https://nfe.sefaz.go.gov.br/nfe/services/NFeConsultaProtocolo4",
        "MG": "https://nfce.fazenda.mg.gov.br/nfce/services/NFeConsultaProtocolo4",
        "MS": "https://nfce.sefaz.ms.gov.br/ws/NFeConsultaProtocolo4",
        "MT": "https://nfce.sefaz.mt.gov.br/nfcews/services/NfeConsulta4",
        "PR": "https://nfce.sefa.pr.gov.br/nfce/NFeConsultaProtocolo4",
        "RS": "https://nfce.sefazrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx",
        "SP": "https://nfce.fazenda.sp.gov.br/ws/NFeConsultaProtocolo4.asmx",
        "SVRS": "https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx",
    },
}
URLS_HOMOLOGACAO = {
    "55": {"SP": "https://homologacao.nfe.fazenda.sp.gov.br/ws/nfeconsultaprotocolo4.asmx",
           "SVRS": "https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx"},
    "65": {"SP": "https://homologacao.nfce.fazenda.sp.gov.br/ws/NFeConsultaProtocolo4.asmx",
           "SVRS": "https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx"},
}
MODELOS = {"55": "NF-e", "65": "NFC-e", "59": "CF-e SAT"}
SITUACAO = {"100": "Autorizada", "150": "Autorizada fora de prazo", "101": "Cancelada",
            "151": "Cancelada fora de prazo", "110": "Denegada", "301": "Denegada", "302": "Denegada",
            "303": "Denegada", "217": "Não consta na SEFAZ"}


def _local(el) -> str:
    return el.tag.split("}")[-1] if isinstance(el.tag, str) else ""


def digito_verificador(chave43: str) -> str:
    """Dígito da chave de acesso (módulo 11, pesos 2 a 9 da direita para a esquerda)."""
    soma = sum(int(d) * (2 + i % 8) for i, d in enumerate(reversed(chave43)))
    resto = soma % 11
    return "0" if resto < 2 else str(11 - resto)


def interpretar_chave(chave: str) -> dict:
    """Dados que a própria chave traz. Erro claro se não tiver 44 números ou o dígito não bater."""
    chave = "".join(c for c in str(chave or "") if c.isdigit())
    if len(chave) != 44:
        raise FiscalServiceError("A chave de acesso deve ter exatamente 44 números.", status=400)
    if digito_verificador(chave[:43]) != chave[43]:
        raise FiscalServiceError("Chave de acesso inválida: o dígito verificador não confere. Leia ou digite de novo.", status=400)
    modelo = chave[20:22]
    if modelo == "59":
        # CF-e SAT: cUF, AAMM, CNPJ, mod, nº de série do SAT (9), nº do cupom (6), cNF (6), DV.
        serie, numero = chave[22:31], chave[31:37]
    else:
        serie, numero = chave[22:25], chave[25:34]
    return {"chave": chave, "uf": UF_SIGLA.get(chave[:2], chave[:2]), "emissao": f"{chave[4:6]}/20{chave[2:4]}",
            "cnpj_emitente": chave[6:20], "modelo": modelo, "tipo": MODELOS.get(modelo, f"Modelo {modelo}"),
            "serie": serie.lstrip("0") or "0", "numero": numero.lstrip("0") or "0"}


def url_autorizador(chave: str, ambiente: str) -> str:
    uf, modelo = UF_SIGLA.get(chave[:2], ""), chave[20:22]
    if modelo not in URLS or not uf:
        raise FiscalServiceError("A SEFAZ só consulta NF-e (modelo 55) e NFC-e (modelo 65) pela chave.", status=400)
    proprios = PROPRIOS_55 if modelo == "55" else PROPRIOS_65
    autorizador = uf if uf in proprios else ("SVAN" if modelo == "55" and uf == "MA" else "SVRS")
    if ambiente == "homologacao":
        hom = URLS_HOMOLOGACAO[modelo]
        return hom.get(autorizador) or hom["SVRS"]
    return URLS[modelo][autorizador]


def build_envelope(chave: str, ambiente: str) -> bytes:
    tp_amb = "1" if ambiente == "producao" else "2"
    corpo = (f'<consSitNFe xmlns="{NFE_NS}" versao="4.00"><tpAmb>{tp_amb}</tpAmb>'
             f"<xServ>CONSULTAR</xServ><chNFe>{chave}</chNFe></consSitNFe>")
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>'
            f'<nfeDadosMsg xmlns="{WSDL_NS}">{corpo}</nfeDadosMsg>'
            "</soap12:Body></soap12:Envelope>").encode("utf-8")


def parse_response(raw: bytes) -> dict:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as error:
        raise FiscalServiceError(f"A SEFAZ devolveu uma resposta que não é XML ({error}).") from error
    ret = next((el for el in root.iter() if _local(el) == "retConsSitNFe"), None)
    if ret is None:
        fault = next((el.text for el in root.iter() if _local(el) in ("Text", "faultstring") and el.text), "")
        raise FiscalServiceError(f"A SEFAZ não devolveu retConsSitNFe. {fault}".strip())

    def text(parent, name):
        el = next((x for x in parent.iter() if _local(x) == name), None) if parent is not None else None
        return (el.text or "").strip() if el is not None and el.text else ""

    prot = next((el for el in ret.iter() if _local(el) == "infProt"), None)
    cstat = text(ret, "cStat")
    # Nota cancelada: o cStat do retorno é 101, e o protocolo de autorização continua em protNFe.
    return {"status": cstat, "motivo": text(ret, "xMotivo"), "situacao": SITUACAO.get(cstat, text(ret, "xMotivo")),
            "autorizada": cstat in ("100", "150"), "protocolo": text(prot, "nProt"),
            "autorizada_em": text(prot, "dhRecbto")}


def consultar(context, chave: str, ambiente: str, *, transport: Transport = urllib_transport) -> dict:
    url = url_autorizador(chave, ambiente)
    headers = {"Content-Type": f'application/soap+xml; charset=utf-8; action="{SOAP_ACTION}"'}
    status, raw = transport("POST", url, build_envelope(chave, ambiente), headers, context)
    if status >= 400 and b"retConsSitNFe" not in raw:
        raise FiscalServiceError(f"A SEFAZ respondeu HTTP {status}.", status=status)
    return parse_response(raw)
