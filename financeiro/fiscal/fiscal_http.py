import ssl
from collections.abc import Callable
from urllib import error as urlerror
from urllib import request as urlrequest

# (método, url, corpo, cabeçalhos, contexto TLS) -> (status HTTP, corpo da resposta)
Transport = Callable[[str, str, bytes | None, dict, ssl.SSLContext | None], tuple[int, bytes]]


class FiscalServiceError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def urllib_transport(method, url, body, headers, context, timeout=60):
    req = urlrequest.Request(url, data=body, method=method, headers=headers)
    try:
        with urlrequest.urlopen(req, timeout=timeout, context=context) as response:
            return response.status, response.read()
    except urlerror.HTTPError as error:
        return error.code, error.read()
    except urlerror.URLError as error:
        raise FiscalServiceError(f"Não foi possível conectar a {url.split('/')[2]}: {error.reason}") from error
    except TimeoutError as error:
        raise FiscalServiceError(f"{url.split('/')[2]} não respondeu em {timeout} s.") from error
