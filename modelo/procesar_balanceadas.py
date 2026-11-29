from pathlib import Path
from collections import defaultdict
from statistics import mean, pstdev

import pandas as pd
from scapy.all import PcapReader, IP, TCP

BASE = Path.home() / "DoH-Lab"
ENTRADA = BASE / "dataset/balanceadas"
SALIDA = BASE / "dataset/procesado/balanceadas_150.csv"

MODOS = {
    "legitimo": 0,
    "control": 0,
    "codificado": 1
}

SEMILLAS = range(301, 307)
registros = []

print("=== PROCESAMIENTO DEL DATASET DoH ===")

for semilla in SEMILLAS:
    for modo, etiqueta in MODOS.items():

        sesion = f"balance_{modo}_{semilla}"
        archivo = ENTRADA / f"{sesion}.pcap"

        if not archivo.is_file():
            raise FileNotFoundError(archivo)

        flujos = defaultdict(list)
        vistos = set()

        with PcapReader(str(archivo)) as captura:
            for p in captura:

                if IP not in p or TCP not in p:
                    continue

                ip = p[IP]
                tcp = p[TCP]

                if (
                    ip.src == "192.168.50.20"
                    and ip.dst == "192.168.50.10"
                    and tcp.dport == 443
                ):
                    flujo = int(tcp.sport)
                    direccion = 1

                elif (
                    ip.src == "192.168.50.10"
                    and ip.dst == "192.168.50.20"
                    and tcp.sport == 443
                ):
                    flujo = int(tcp.dport)
                    direccion = -1

                else:
                    continue

                tamano = len(bytes(tcp.payload))

                if tamano == 0:
                    continue

                clave = (
                    flujo, direccion,
                    int(tcp.seq), tamano
                )

                if clave in vistos:
                    continue

                vistos.add(clave)

                flujos[flujo].append((
                    float(p.time),
                    direccion,
                    tamano
                ))

        if len(flujos) != 1:
            raise RuntimeError(
                f"{sesion}: se esperaban 1 conexion, "
                f"se encontraron {len(flujos)}"
            )

        contador = 0

        for flujo, paquetes in flujos.items():

            # Exclusion provisional de tres segmentos
            # iniciales con carga del intercambio TLS.
            datos = paquetes[3:]

            if len(datos) < 10:
                raise RuntimeError(
                    f"{sesion}: segmentos insuficientes"
                )

            for ventana in [5, 10]:

                indice = 0

                for inicio in range(
                    0,
                    len(datos) - ventana + 1,
                    ventana
                ):

                    bloque = datos[inicio:inicio+ventana]

                    tiempos = [x[0] for x in bloque]
                    tamanos = [x[2] for x in bloque]

                    cliente = [
                        x[2] for x in bloque
                        if x[1] == 1
                    ]

                    servidor = [
                        x[2] for x in bloque
                        if x[1] == -1
                    ]

                    intervalos = [
                        max(0, tiempos[i]-tiempos[i-1])
                        for i in range(1, len(tiempos))
                    ]

                    indice += 1
                    contador += 1

                    registros.append({
                        "sesion": sesion,
                        "semilla": semilla,
                        "modo": modo,
                        "flujo": flujo,
                        "ventana": ventana,
                        "indice": indice,
                        "duracion_ventana": max(
                            0, tiempos[-1]-tiempos[0]
                        ),
                        "bytes_cliente": sum(cliente),
                        "bytes_servidor": sum(servidor),
                        "paquetes_cliente": len(cliente),
                        "paquetes_servidor": len(servidor),
                        "tamano_promedio": mean(tamanos),
                        "desviacion_tamano": pstdev(tamanos),
                        "intervalo_promedio": mean(intervalos),
                        "etiqueta": etiqueta
                    })

        print(
            f"{sesion}: "
            f"{len(paquetes)} segmentos, "
            f"{contador} ventanas"
        )

df = pd.DataFrame(registros)

if df.empty or df.isna().any().any():
    raise RuntimeError(
        "Dataset vacio o con valores faltantes"
    )

SALIDA.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(SALIDA, index=False)

print("\n=== RESUMEN DEL DATASET ===")
print("Sesiones:", df["sesion"].nunique())
print("Registros:", len(df))
print("Ventanas:", df["ventana"].value_counts().to_dict())
print("Etiquetas:", df["etiqueta"].value_counts().to_dict())
print("Valores faltantes:", int(df.isna().sum().sum()))

print("\nRegistros por categoria:")
print(df.groupby("modo").size().to_string())

print("\nArchivo generado:", SALIDA)
print("PROCESAMIENTO FINALIZADO")
