import base64
import http.client
import ssl
import struct
import sys
import time

if len(sys.argv) != 2 or sys.argv[1] not in ("legitimo", "codificado"):
    sys.exit("Uso: python3 cliente_persistente.py legitimo|codificado")

modo = sys.argv[1]

contexto = ssl._create_unverified_context()

conexion = http.client.HTTPSConnection(
    "192.168.50.10",
    443,
    context=contexto,
    timeout=10
)

print("=== CLIENTE DoH PERSISTENTE ===")
print("Modo:", modo)
print("Servidor: 192.168.50.10")

try:
    for i in range(20):

        if modo == "legitimo":
            dominio = f"servicio{i:03d}.lab.test"

        else:
            mensaje = f"UNI-DATOS-PRUEBA-{i:03d}".encode()

            codigo = base64.b32encode(
                mensaje
            ).decode().rstrip("=").lower()

            dominio = f"x-{codigo}.lab.test"

        qname = b"".join(
            bytes([len(parte)]) + parte.encode()
            for parte in dominio.split(".")
        ) + b"\x00"

        consulta = (
            struct.pack("!HHHHHH", i+1, 0x0100, 1, 0, 0, 0)
            + qname
            + struct.pack("!HH", 1, 1)
        )

        codigo_dns = base64.urlsafe_b64encode(
            consulta
        ).decode().rstrip("=")

        conexion.request(
            "GET",
            "/dns-query?dns=" + codigo_dns,
            headers={"Accept": "application/dns-message"}
        )

        respuesta = conexion.getresponse()
        contenido = respuesta.read()

        if respuesta.status != 200 or len(contenido) < 12:
            raise RuntimeError("Respuesta DoH incorrecta")

        print(f"Consulta {i+1}/20: HTTP {respuesta.status}")

        time.sleep(0.3)

finally:
    conexion.close()

print("SESION PERSISTENTE FINALIZADA")
