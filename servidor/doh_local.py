import base64
import ssl
import struct
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs

BASE = Path(__file__).resolve().parent

class ServidorDoH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        try:
            url = urlsplit(self.path)

            if url.path != "/dns-query":
                self.send_error(404)
                return

            parametro = parse_qs(url.query).get("dns", [None])[0]

            if not parametro:
                self.send_error(400, "Falta parametro DNS")
                return

            datos = base64.urlsafe_b64decode(
                parametro + "=" * (-len(parametro) % 4)
            )

            identificador = struct.unpack("!H", datos[:2])[0]

            posicion = 12
            etiquetas = []

            while True:
                longitud = datos[posicion]
                posicion += 1

                if longitud == 0:
                    break

                if longitud > 63:
                    raise ValueError("Etiqueta DNS invalida")

                etiqueta = datos[posicion:posicion + longitud]
                etiquetas.append(etiqueta.decode("ascii"))
                posicion += longitud

            pregunta = datos[12:posicion + 4]
            dominio = ".".join(etiquetas)

            if dominio.startswith("x-") and dominio.endswith(".lab.test"):
                codigo = etiquetas[0][2:]
                mensaje = base64.b32decode(
                    codigo.upper() + "=" * (-len(codigo) % 8)
                )

                print(
                    "DATOS RECIBIDOS:",
                    mensaje.hex(),
                    flush=True
                )
            else:
                print("CONSULTA LEGITIMA:", dominio, flush=True)

            cabecera = struct.pack(
                "!HHHHHH",
                identificador, 0x8180, 1, 1, 0, 0
            )

            respuesta = (
                cabecera + pregunta +
                b"\xc0\x0c" +
                struct.pack("!HHIH", 1, 1, 60, 4) +
                bytes([192, 0, 2, 10])
            )

            self.send_response(200)
            self.send_header(
                "Content-Type", "application/dns-message"
            )
            self.send_header("Content-Length", str(len(respuesta)))
            self.end_headers()
            self.wfile.write(respuesta)

        except Exception as error:
            self.send_error(400, str(error))

    def log_message(self, formato, *argumentos):
        pass

servidor = HTTPServer(
    ("192.168.50.10", 443),
    ServidorDoH
)

contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
contexto.minimum_version = ssl.TLSVersion.TLSv1_2
contexto.load_cert_chain(
    str(BASE / "certificado.pem"),
    str(BASE / "clave.pem")
)

servidor.socket = contexto.wrap_socket(
    servidor.socket,
    server_side=True
)

print("SERVIDOR DoH LOCAL FUNCIONANDO", flush=True)
print("IP: 192.168.50.10", flush=True)
print("Puerto HTTPS: 443", flush=True)
print("Esperando consultas...", flush=True)

servidor.serve_forever()
