# Envios Flash

Ponto de partida limpo do Envios Flash. O código anterior saiu deste repositório; ficaram só:

- a logo do caminhão com raio (`static/img/logo-envios-flash.png` e o ícone `logo-envios-flash-icone.png`);
- o padrão visual: cores, fonte, menu lateral, barra superior, painéis, botões e a tela de entrada (`static/style.css` e `templates/base.html`).

O código antigo continua no histórico do Git (último commit antes da limpeza: `701c63d`).

## Rodar localmente

```
pip install -r requirements.txt
python app.py
```

Abre em http://127.0.0.1:5000.

## Como usar o padrão visual

Cada tela nova estende `templates/base.html` e escreve o conteúdo no bloco `body`. Os itens do menu lateral
ficam no bloco `menu`. Classes prontas: `page-heading`, `panel`, `panel-title`, `btn-brand`, `empty-result`,
`login-page` com `login-card`.

## Render

O `render.yaml` publica o app no serviço `envios-flash-sistema`. O disco `/var/data` e as variáveis de ambiente
foram mantidos, então os dados que já estão no Render não são apagados.
