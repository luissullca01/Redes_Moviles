from scapy.all import PcapReader, IP, TCP
from pathlib import Path
from collections import defaultdict
from statistics import mean, pstdev
import pandas as pd

base = Path.home() / "DoH-Lab"

capturas = [
    ("doh_persistente_legitimo_04", 0),
    ("doh_persistente_codificado_04", 1)
]

registros = []

for sesion, etiqueta in capturas:

    archivo = base / "dataset/persistente" / f"{sesion}.pcap"
    conexiones = defaultdict(list)
    vistos = set()

    with PcapReader(str(archivo)) as captura:
        for p in captura:
            if IP not in p or TCP not in p:
                continue

            ip = p[IP]
            tcp = p[TCP]

            if (ip.src == "192.168.50.20"
                and ip.dst == "192.168.50.10"
                and tcp.dport == 443):
                flujo = tcp.sport
                direccion = 1

            elif (ip.src == "192.168.50.10"
                  and ip.dst == "192.168.50.20"
                  and tcp.sport == 443):
                flujo = tcp.dport
                direccion = -1
            else:
                continue

            tamano = len(bytes(tcp.payload))

            if tamano == 0:
                continue

            clave = (flujo, direccion, int(tcp.seq), tamano)

            if clave in vistos:
                continue

            vistos.add(clave)

            conexiones[flujo].append(
                (float(p.time), direccion, tamano)
            )

    print(f"\n=== SESION: {sesion} ===")
    print("Conexiones:", len(conexiones))

    for flujo, paquetes in conexiones.items():

        # Descartamos provisionalmente los tres primeros
        # segmentos con carga, asociados al inicio TLS.
        # Es una heuristica que se validara posteriormente.
        datos = paquetes[3:]

        print("Flujo:", flujo)
        print("Segmentos con carga:", len(paquetes))
        print("Segmentos posteriores:", len(datos))

        for ventana in [5, 10]:

            indice = 0

            for inicio in range(0, len(datos)-ventana+1, ventana):

                bloque = datos[inicio:inicio+ventana]

                tiempos = [x[0] for x in bloque]
                tamanos = [x[2] for x in bloque]

                cliente = [
                    x[2] for x in bloque if x[1] == 1
                ]

                servidor = [
                    x[2] for x in bloque if x[1] == -1
                ]

                diferencias = [
                    tiempos[i] - tiempos[i-1]
                    for i in range(1, len(tiempos))
                ]

                indice += 1

                registros.append({
                    "sesion": sesion,
                    "flujo": flujo,
                    "ventana": ventana,
                    "indice": indice,
                    "duracion_ventana": max(
                        0, tiempos[-1] - tiempos[0]
                    ),
                    "bytes_cliente": sum(cliente),
                    "bytes_servidor": sum(servidor),
                    "paquetes_cliente": len(cliente),
                    "paquetes_servidor": len(servidor),
                    "tamano_promedio": mean(tamanos),
                    "desviacion_tamano": pstdev(tamanos),
                    "intervalo_promedio": mean(diferencias),
                    "etiqueta": etiqueta
                })

df = pd.DataFrame(registros)

if df.empty:
    raise SystemExit("No se generaron ventanas.")

salida = base / "dataset/procesado/persistentes_04.csv"
salida.parent.mkdir(parents=True, exist_ok=True)

df.to_csv(salida, index=False)

print("\n=== EXTRACCION PERSISTENTE ===")
print("Registros generados:", len(df))
print("Ventanas:", df["ventana"].value_counts().to_dict())
print("Etiquetas:", df["etiqueta"].value_counts().to_dict())
print("Valores faltantes:", int(df.isna().sum().sum()))
print("Archivo:", salida)
print("\nEXTRACCION PERSISTENTE FINALIZADA")
