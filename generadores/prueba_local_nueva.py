import sys
import base64
import struct
import ssl
import urllib.request
import time

if len(sys.argv) != 2 or sys.argv[1] not in ("legitimo", "codificado"):
    sys.exit("Uso: python3 prueba_local_nueva.py legitimo|codificado")

modo = sys.argv[1]
contexto = ssl._create_unverified_context()

nombres = [
    "ventas", "correo", "intranet", "documentos",
    "inventario", "servidor", "backup", "portal",
    "clientes", "administracion"
]

print("=== PRUEBA INDEPENDIENTE ===")
print("Tipo de tráfico:", modo)

for i in range(20):

    if modo == "legitimo":
        dominio = f"{nombres[i % len(nombres)]}{i:02d}.lab.test"
    else:
        mensaje = f"UNI-PRUEBA-NUEVA-{i:03d}".encode()
        codigo = base64.b32encode(mensaje).decode().rstrip("=").lower()
        dominio = f"x-{codigo}.lab.test"

    qname = b"".join(
        bytes([len(p)]) + p.encode()
        for p in dominio.split(".")
    ) + b"\x00"

    consulta = (
        struct.pack("!HHHHHH", 1234, 0x0100, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
    )

    codigo = base64.urlsafe_b64encode(
        consulta
    ).decode().rstrip("=")

    url = "https://192.168.50.10/dns-query?dns=" + codigo

    solicitud = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-message",
            "Connection": "close"
        }
    )

    with urllib.request.urlopen(
        solicitud, context=contexto, timeout=10
    ) as respuesta:
        contenido = respuesta.read()
        if respuesta.status != 200 or len(contenido) < 12:
            raise RuntimeError("Respuesta DNS no válida")

        print(f"Consulta {i+1}/20: HTTP {respuesta.status}")

    time.sleep(0.3)

print("PRUEBA FINALIZADA")
