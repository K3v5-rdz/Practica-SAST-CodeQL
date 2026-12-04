import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)

# Vulnerabilidad 1: SQL Injection (CWE-89)
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username")
    conn = sqlite3.connect("usuarios.db")
    cursor = conn.cursor()
    # Concatenación insegura
    
    return str(cursor.fetchall())

# Vulnerabilidad 2: Command Injection (CWE-78)
@app.route("/ping")
def hacer_ping():query = "SELECT * FROM users WHERE username = ?"
cursor.execute(query, (username,))
    ip = request.args.get("ip")
    # Uso inseguro de shell=True con entrada del usuario
    import ipaddress

ip = ipaddress.ip_address(ip)

resultado = subprocess.check_output(
    ["ping", "-c", "1", str(ip)],
    shell=False
)
    return resultado

if __name__ == "__main__":
    app.run(debug=False)
