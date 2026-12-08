
import sqlite3
import subprocess
import ipaddress
import platform
from flask import Flask, request, jsonify

app = Flask(__name__)

# Vulnerabilidad 1 corregida: SQL Injection (CWE-89)
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username")

    if not username:
        return jsonify({"error": "Falta el nombre de usuario"}), 400

    try:
        conn = sqlite3.connect("usuarios.db")
        cursor = conn.cursor()

        # Consulta parametrizada
        query = "SELECT * FROM users WHERE username = ?"
        cursor.execute(query, (username,))

        usuario = cursor.fetchall()
        conn.close()

        return jsonify(usuario)

    except sqlite3.Error:
        return jsonify({"error": "Error al consultar la base de datos"}), 500


# Vulnerabilidad 2 corregida: Command Injection (CWE-78)
@app.route("/ping")
def hacer_ping():
    ip = request.args.get("ip")

    if not ip:
        return jsonify({"error": "Falta la dirección IP"}), 400

    try:
        # Validar que sea una dirección IP legítima
        direccion = ipaddress.ip_address(ip)

        # Seleccionar el parámetro según el sistema operativo
        parametro = "-n" if platform.system() == "Windows" else "-c"

        # Ejecutar ping sin utilizar shell
        resultado = subprocess.run(
            ["ping", parametro, "1", str(direccion)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5
        )

        return jsonify({
            "ip": str(direccion),
            "resultado": resultado.stdout,
            "estado": resultado.returncode
        })

    except ValueError:
        return jsonify({"error": "Dirección IP no válida"}), 400

    except subprocess.TimeoutExpired:
        return jsonify({"error": "Tiempo de espera agotado"}), 408

    except OSError:
        return jsonify({"error": "No se pudo ejecutar ping"}), 500


if __name__ == "__main__":
    app.run(debug=False)
