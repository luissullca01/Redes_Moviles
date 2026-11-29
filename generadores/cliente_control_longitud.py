import base64
import http.client
import ssl
import struct
import time

contexto = ssl._create_unverified_context()

conexion = http.client.HTTPSConnection(
    "192.168.50.10",
    443,
    context=contexto,
    timeout=10
)

print("=== CONTROL DE LONGITUD ===")
print("Generando consultas legitimas largas")

try:
    for i in range(20):
        mensaje = f"UNI-DATOS-PRUEBA-{i:03d}".encode()

        codigo = base64.b32encode(
            mensaje
        ).decode().rstrip("=").lower()

        longitud_objetivo = len("x-" + codigo)

        prefijo = f"servicio{i:03d}"
        etiqueta = prefijo + "a" * (
            longitud_objetivo - len(prefijo)
        )

        dominio = etiqueta + ".lab.test"

        qname = b"".join(
            bytes([len(parte)]) + parte.encode()
            for parte in dominio.split(".")
        ) + b"\x00"

        consulta = (
            struct.pack(
                "!HHHHHH", i + 1, 0x0100, 1, 0, 0, 0
            )
            + qname
            + struct.pack("!HH", 1, 1)
        )

        dns = base64.urlsafe_b64encode(
            consulta
        ).decode().rstrip("=")

        conexion.request(
            "GET",
            "/dns-query?dns=" + dns,
            headers={"Accept": "application/dns-message"}
        )

        respuesta = conexion.getresponse()
        contenido = respuesta.read()

        if respuesta.status != 200 or len(contenido) < 12:
            raise RuntimeError("Respuesta invalida")

        print(f"Consulta {i+1}/20: HTTP {respuesta.status}")

        time.sleep(0.3)

finally:
    conexion.close()

print("CONTROL DE LONGITUD FINALIZADO")
