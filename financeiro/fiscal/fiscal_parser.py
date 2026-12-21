"""Leitura de XML de NF-e e NFS-e (portado de parse_xml/parse_nfse_nacional_xml do server.py).

Funções puras: recebem os bytes do XML e devolvem um dicionário normalizado, sem tocar
no banco. Cobre os três formatos que a empresa recebe hoje:
  - NF-e modelo 55 (<nfeProc>/<NFe><infNFe>)
  - NFS-e padrão nacional (<NFSe><infNFSe>, com <infDPS>)
  - NFS-e municipal ABRASF (<CompNfse>, usado pela GissOnline de Jundiaí)
"""
import re
from xml.etree import ElementTree as ET

NFE_TPAG = {
    "01": "Dinheiro", "02": "Cheque", "03": "Cartão de Crédito", "04": "Cartão de Débito",
    "05": "Crédito Loja", "10": "Vale Alimentação", "11": "Vale Refeição", "12": "Vale Presente",
    "13": "Vale Combustível", "15": "Boleto Bancário", "16": "Depósito Bancário", "17": "PIX",
    "18": "Transferência bancária / Carteira digital", "19": "Programa de fidelidade / Cashback",
    "20": "PIX Estático", "21": "Crédito em Loja", "22": "Pagamento Eletrônico não Informado",
    "90": "Sem pagamento", "99": "Outros",
}

TAX_FIELDS = ("icms", "icms_st", "ipi", "pis", "cofins", "iss", "irrf", "inss", "csll", "ibs", "cbs")


class FiscalParseError(ValueError):
    pass


def digits(value) -> str:
    return re.sub(r"\D", "", str(value or ""))


def _local(el) -> str:
    return el.tag.split("}")[-1] if isinstance(el.tag, str) else ""


def _find(parent, *names):
    """Desce pelos nomes em sequência (ignorando namespace), como o find() do legado."""
    current = parent
    for name in names:
        if current is None:
            return None
        current = next((el for el in current.iter() if _local(el) == name and el is not current), None)
    return current


def _text(parent, *names) -> str:
    el = _find(parent, *names)
    return (el.text or "").strip() if el is not None and el.text else ""


def _first_element(parent, *alternatives):
    # Element vazio é "falso" em Python, então nada de `a or b` entre elementos.
    for name in alternatives:
        el = _find(parent, name)
        if el is not None:
            return el
    return None


def _first_text(parent, *alternatives) -> str:
    for name in alternatives:
        value = _text(parent, name)
        if value:
            return value
    return ""


def _amount(value) -> float:
    text = str(value or "").strip().replace("R$", "").replace(" ", "")
    if not text:
        return 0.0
    if "," in text:
        text = text.replace(".", "").replace(",", ".")
    try:
        return round(float(text), 2)
    except ValueError:
        return 0.0


def _date(value) -> str:
    text = str(value or "").strip()
    match = re.match(r"(\d{4})-(\d{2})-(\d{2})", text)
    if match:
        return "-".join(match.groups())
    match = re.match(r"(\d{2})/(\d{2})/(\d{4})", text)
    if match:
        day, month, year = match.groups()
        return f"{year}-{month}-{day}"
    return ""


def _party(el) -> dict:
    if el is None:
        return {"tax_id": "", "name": ""}
    tax_id = _first_text(el, "CNPJ", "CPF", "Cnpj", "Cpf", "NIF")
    name = _first_text(el, "xNome", "RazaoSocial", "NomeFantasia")
    return {"tax_id": digits(tax_id) or tax_id, "name": name}


def _empty_taxes() -> dict:
    return {name: 0.0 for name in TAX_FIELDS}


def nfe_key_is_valid(key: str) -> bool:
    """Chave da NF-e: 44 dígitos, o último é o DV em módulo 11 (pesos 2..9 da direita)."""
    if not re.fullmatch(r"\d{44}", key or ""):
        return False
    total = sum(int(d) * (2 + i % 8) for i, d in enumerate(reversed(key[:43])))
    dv = 11 - total % 11
    return int(key[43]) == (0 if dv >= 10 else dv)


def kind_from_key(key: str) -> str:
    """44 dígitos = NF-e; 50 dígitos = NFS-e padrão nacional."""
    key = digits(key)
    if len(key) == 44:
        if not nfe_key_is_valid(key):
            raise FiscalParseError("Chave de NF-e inválida: o dígito verificador não confere.")
        return "NF-e"
    if len(key) == 50:
        return "NFS-e"
    raise FiscalParseError("A chave de acesso deve ter 44 dígitos (NF-e) ou 50 dígitos (NFS-e nacional).")


def _parse_nfe(root) -> dict:
    inf = _find(root, "infNFe") if _local(root) != "infNFe" else root
    if inf is None:
        raise FiscalParseError("XML de NF-e sem o grupo <infNFe>.")
    key = digits(inf.get("Id"))[-44:] or digits(_text(root, "chNFe"))
    ide = _find(inf, "ide")
    totals = _find(inf, "ICMSTot")
    taxes = _empty_taxes()
    taxes.update({
        "icms": _amount(_text(totals, "vICMS")),
        "icms_st": _amount(_text(totals, "vST")),
        "ipi": _amount(_text(totals, "vIPI")),
        "pis": _amount(_text(totals, "vPIS")),
        "cofins": _amount(_text(totals, "vCOFINS")),
        # Reforma tributária (NT 2025.002): totais de IBS e CBS no grupo <IBSCBSTot>. (18/11/2026) Carlos: até o fim de
        # 2026 são só teste e não geram despesa nem receita: ficam aqui só como informação. O valor da nota é o vNF
        # (sem IBS/CBS), nunca o vNFTot.
        "ibs": _amount(_text(inf, "IBSCBSTot", "gIBS", "vIBS")),
        "cbs": _amount(_text(inf, "IBSCBSTot", "gCBS", "vCBS")),
    })
    products = [(_text(det, "xProd")) for det in inf.iter() if _local(det) == "det"]
    description = products[0] if products else ""
    if len(products) > 1:
        description += f" e mais {len(products) - 1} item(ns)"
    payments = []
    for detail in (el for el in inf.iter() if _local(el) == "detPag"):
        method = NFE_TPAG.get(_text(detail, "tPag"), "")
        if method and method not in payments:
            payments.append(method)
    total = _amount(_text(totals, "vNF"))
    # (18/11/2026) CFOP de cada item, finalidade (finNFe 4 = devolução) e as notas referenciadas (refNFe):
    # o sistema decide pelo CFOP se a nota gera conta, não gera ou abate a conta da nota original.
    cfops = []
    for det in (el for el in inf.iter() if _local(el) == "det"):
        prod = _find(det, "prod")
        code = digits(_text(prod, "CFOP")) if prod is not None else ""
        if code:
            cfops.append({"cfop": code, "valor": _amount(_text(prod, "vProd"))})
    refs = []
    for el in inf.iter():
        if _local(el) in ("refNFe", "refNFeSig"):
            ref = digits(el.text)
            if len(ref) == 44 and ref not in refs:
                refs.append(ref)
    return {
        "kind": "NF-e",
        "cfops": cfops,
        "purpose": _text(ide, "finNFe"),
        "operation_type": _text(ide, "tpNF"),   # 0 = entrada, 1 = saída (de quem emitiu)
        "referenced_keys": refs,
        "access_key": key,
        "number": _text(ide, "nNF"),
        "series": _text(ide, "serie"),
        "issue_date": _date(_first_text(ide, "dhEmi", "dEmi")),
        "provider": _party(_find(inf, "emit")),
        "taker": _party(_find(inf, "dest")),
        "carrier": _party(_find(inf, "transporta")),
        "gross_amount": total,
        "net_amount": total,
        "taxes": taxes,
        "retained_amount": 0.0,
        "iss_retained": False,
        "description": description,
        "payment_methods": payments,
        "layout": "NF-e modelo 55",
    }


def _parse_nfse_nacional(root) -> dict:
    inf = _find(root, "infNFSe") if _local(root) != "infNFSe" else root
    dps = _find(inf, "infDPS")
    match = re.search(r"(\d{50})", inf.get("Id") or "")
    taxes = _empty_taxes()
    taxes.update({
        "iss": _amount(_text(inf, "vISSQN")),
        "irrf": _amount(_text(inf, "vRetIRRF")),
        "inss": _amount(_text(inf, "vRetCP")),
        "csll": _amount(_text(inf, "vRetCSLL")),
        "pis": _amount(_text(inf, "vPis")),
        "cofins": _amount(_text(inf, "vCofins")),
        # (19/11/2026) Carlos: "retirar cbs e ibs de contas a receber, Até 31/12/2026 é só teste." IBS e CBS da NFS-e
        # (grupo totCIBS) ficam só como informação. O valor é o vLiq (sem IBS/CBS), nunca o vTotNF.
        "ibs": _amount(_text(inf, "totCIBS", "vIBSTot")),
        "cbs": _amount(_text(inf, "totCIBS", "vCBS")),
    })
    gross = _amount(_text(inf, "vServ"))
    net = _amount(_text(inf, "vLiq")) or gross
    return {
        "kind": "NFS-e",
        "access_key": match.group(1) if match else "",
        "number": _text(inf, "nNFSe"),
        "series": _text(dps, "serie") if dps is not None else "",
        "issue_date": _date((_text(dps, "dhEmi") if dps is not None else "") or _text(inf, "dhProc")),
        "provider": _party(_find(inf, "emit")),
        "taker": _party(_find(dps, "toma") if dps is not None else None),
        "carrier": {"tax_id": "", "name": ""},
        "gross_amount": gross,
        "net_amount": net,
        "taxes": taxes,
        "retained_amount": _amount(_text(inf, "vTotalRet")),
        "iss_retained": _text(inf, "tpRetISSQN") == "2",
        "description": _text(inf, "xDescServ"),
        "payment_methods": [],
        "layout": "NFS-e padrão nacional",
    }


def _parse_nfse_abrasf(root) -> dict:
    inf = _first_element(root, "InfNfse") if _local(root) != "InfNfse" else root
    inf = root if inf is None else inf
    values = _first_element(inf, "Valores")
    values = inf if values is None else values
    provider = _first_element(inf, "PrestadorServico", "Prestador")
    taker = _first_element(inf, "TomadorServico", "Tomador")
    taxes = _empty_taxes()
    taxes.update({
        "iss": _amount(_text(values, "ValorIss")),
        "irrf": _amount(_text(values, "ValorIr")),
        "inss": _amount(_text(values, "ValorInss")),
        "csll": _amount(_text(values, "ValorCsll")),
        # (20/11/2026) GISS (ABRASF 2.04 com a reforma): PIS e COFINS vêm em trib/tribFed/piscofins (vPis/vCofins),
        # não em ValorPis/ValorCofins. Sem isso a NFS-e 404 dos Correios ficava com PIS e COFINS zerados.
        "pis": _amount(_first_text(values, "ValorPis", "vPis")),
        "cofins": _amount(_first_text(values, "ValorCofins", "vCofins")),
    })
    gross = _amount(_text(values, "ValorServicos"))
    net = _amount(_text(inf, "ValorLiquidoNfse")) or gross
    iss_retained = _text(inf, "IssRetido") == "1"
    retained = sum(taxes[k] for k in ("irrf", "inss", "csll", "pis", "cofins")) if net < gross else 0.0
    if iss_retained:
        retained += taxes["iss"]
    verification = _text(inf, "CodigoVerificacao")
    number = _text(inf, "Numero")
    provider_party = _party(provider)
    # A chave fica como sempre foi (com o CNPJ do PrestadorServico, mesmo vazio), para a nota já importada não entrar de novo.
    access_key = f"{provider_party['tax_id']}-{number}-{verification}" if number else ""
    if not provider_party["tax_id"]:
        # (20/11/2026) GISS: o PrestadorServico não traz o CNPJ; ele está em DeclaracaoPrestacaoServico/Prestador.
        declared = _party(_find(inf, "Prestador"))
        if declared["tax_id"]:
            provider_party = {"tax_id": declared["tax_id"], "name": provider_party["name"] or declared["name"]}
    return {
        "kind": "NFS-e",
        # A NFS-e municipal não tem chave nacional: a identificação única é prestador + número + código.
        "access_key": access_key,
        "number": number,
        "series": "",
        "issue_date": _date(_text(inf, "DataEmissao")),
        "provider": provider_party,
        "taker": _party(taker),
        "carrier": {"tax_id": "", "name": ""},
        "gross_amount": gross,
        "net_amount": net,
        "taxes": taxes,
        "retained_amount": round(retained, 2),
        "iss_retained": iss_retained,
        "description": _text(inf, "Discriminacao"),
        "payment_methods": [],
        "layout": "NFS-e municipal ABRASF",
    }


# (03/11/2026) Carlos: "Notas canceladas não devem entrar em contas a receber."
# NF-e: protocolo com cStat 101/151/155 (cancelamento homologado) ou evento 110111 junto do XML.
# NFS-e nacional: eventos e101101 (cancelamento), e105102 (cancelamento por substituição),
# e105105 (cancelamento deferido em análise fiscal) e e305101 (cancelamento por ofício).
# NFS-e ABRASF: a CompNfse traz <NfseCancelamento> (cancelada) ou <NfseSubstituicao> (substituída por outra).
NFE_CSTAT_CANCELADA = {"101", "151", "155"}
NFE_EVENTO_CANCELAMENTO = {"110111", "110112"}
NFSE_EVENTOS_CANCELAMENTO = {"e101101", "e105102", "e105105", "e305101"}
NFE_CSTAT_EVENTO_OK = {"135", "136", "155"}


def _is_cancelled(root) -> bool:
    tags = {_local(el) for el in root.iter()}
    if tags & ({"NfseCancelamento", "NfseSubstituicao"} | NFSE_EVENTOS_CANCELAMENTO):
        return True
    for prot in (el for el in root.iter() if _local(el) == "infProt"):
        if _text(prot, "cStat") in NFE_CSTAT_CANCELADA:
            return True
    return cancellation_event_root(root) is not None


def cancellation_event_root(root):
    """Chave da nota quando o XML é (ou traz) um evento de cancelamento aceito; None se não for."""
    eventos = [el for el in root.iter() if _local(el) == "infEvento"]
    pedido = next((ev for ev in eventos if _text(ev, "tpEvento") in NFE_EVENTO_CANCELAMENTO and _text(ev, "chNFe")), None)
    if pedido is not None:
        retornos = [_text(ev, "cStat") for ev in eventos if _text(ev, "cStat")]
        # sem retorno junto: é o evento já distribuído (aceito); com retorno, só vale se a SEFAZ registrou
        if not retornos or any(c in NFE_CSTAT_EVENTO_OK for c in retornos):
            return digits(_text(pedido, "chNFe"))
    tags = {_local(el) for el in root.iter()}
    if tags & NFSE_EVENTOS_CANCELAMENTO:
        key = _text(root, "chNFSe")  # a nota cancelada (nunca a substituta, chNFSeSubst)
        match = re.search(r"(\d{50})", key) or re.search(r"(\d{50})", " ".join(el.get("Id") or "" for el in root.iter()))
        if match:
            return match.group(1)
    return None


def cancellation_event(blob: bytes):
    """Evento de cancelamento distribuído pela SEFAZ/Ambiente Nacional: devolve a chave da nota cancelada."""
    try:
        root = ET.fromstring(blob)
    except ET.ParseError:
        return None
    return cancellation_event_root(root)


def parse_fiscal_xml(blob: bytes) -> dict:
    try:
        root = ET.fromstring(blob)
    except ET.ParseError as error:
        raise FiscalParseError(f"O arquivo não é um XML válido ({error}).") from error
    tags = {_local(el) for el in root.iter()}
    namespace = root.tag.split("}")[0].lstrip("{").lower() if "}" in root.tag else ""
    if "infNFe" in tags or _local(root) in ("NFe", "nfeProc"):
        parsed = _parse_nfe(root)
    elif "infNFSe" in tags:
        parsed = _parse_nfse_nacional(root)
    elif "InfNfse" in tags or "CompNfse" in tags or "nfse" in namespace:
        parsed = _parse_nfse_abrasf(root)
    else:
        raise FiscalParseError("O XML não é uma NF-e nem uma NFS-e reconhecida.")
    parsed["cancelled"] = _is_cancelled(root)
    parsed["warnings"] = []
    if parsed["cancelled"]:
        parsed["warnings"].append("Nota cancelada.")
    if not parsed["access_key"]:
        parsed["warnings"].append("Chave de acesso não encontrada no XML.")
    if parsed["kind"] == "NF-e" and parsed["access_key"] and not nfe_key_is_valid(parsed["access_key"]):
        parsed["warnings"].append("O dígito verificador da chave de acesso não confere.")
    if not parsed["provider"]["tax_id"]:
        parsed["warnings"].append("CNPJ/CPF do emitente não encontrado.")
    if parsed["gross_amount"] <= 0:
        parsed["warnings"].append("Valor total da nota não encontrado ou zerado.")
    return parsed
