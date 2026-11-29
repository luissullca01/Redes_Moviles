import base64
import http.client
import random
import ssl
import string
import struct
import sys
import time

if len(sys.argv) != 3:
    sys.exit(
        "Uso: python3 generar_sesion_balanceada.py "
        "legitimo|control|codificado SEMILLA"
    )

modo = sys.argv[1]

if modo not in ("legitimo", "control", "codificado"):
    sys.exit("Modo incorrecto")

semilla = int(sys.argv[2])

longitudes = random.Random(semilla)
contenido = random.Random(semilla + 10000)
relleno = random.Random(semilla + 20000)
tiempos = random.Random(semilla + 30000)

contexto = ssl._create_unverified_context()

conexion = http.client.HTTPSConnection(
    "192.168.50.10",
    443,
    context=contexto,
    timeout=10
)

print("=== NUEVA SESION CONTROLADA ===")
print("Modo:", modo)
print("Semilla:", semilla)

try:
    for i in range(20):
        cantidad = longitudes.randint(8, 22)

        texto = "".join(
            contenido.choices(
                string.ascii_uppercase + string.digits,
                k=cantidad
            )
        )

        mensaje = f"UNI-{semilla:03d}-{i:03d}-{texto}".encode()

        codigo = base64.b32encode(
            mensaje
        ).decode().rstrip("=").lower()

        etiqueta_codificada = "x-" + codigo

        if modo == "codificado":
            etiqueta = etiqueta_codificada

        elif modo == "control":
            prefijo = f"servicio{i:03d}"
            faltantes = len(etiqueta_codificada) - len(prefijo)

            etiqueta = prefijo + "".join(
                relleno.choices(
                    string.ascii_lowercase,
                    k=faltantes
                )
            )

        else:
            etiqueta = f"servicio{i:03d}"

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
        datos = respuesta.read()

        if respuesta.status != 200 or len(datos) < 12:
            raise RuntimeError("Respuesta DoH incorrecta")

        print(
            f"Consulta {i+1}/20: "
            f"HTTP {respuesta.status} | "
            f"Longitud DNS: {len(consulta)}"
        )

        time.sleep(tiempos.uniform(0.2, 0.6))

finally:
    conexion.close()

print("SESION BALANCEADA FINALIZADA")
