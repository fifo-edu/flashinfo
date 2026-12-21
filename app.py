"""Envios Flash: ponto de partida limpo.

Só tem a página inicial com a logo e o padrão visual (templates/base.html e static/style.css).
O código do novo aplicativo entra a partir daqui.
"""
import os

from flask import Flask, render_template

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-apenas-local")


@app.route("/")
def inicio():
    return render_template("index.html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
