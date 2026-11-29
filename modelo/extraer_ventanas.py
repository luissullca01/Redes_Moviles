from scapy.all import PcapReader, IP, TCP
from collections import defaultdict
from pathlib import Path
import argparse
import csv

parser = argparse.ArgumentParser()
parser.add_argument("pcap")
parser.add_argument("--sesion", required=True)
parser.add_argument("--etiqueta", type=int, choices=[0, 1], required=True)
parser.add_argument("--salida", required=True)
args = parser.parse_args()

flujos = defaultdict(list)

with PcapReader(args.pcap) as captura:
    for p in captura:
        if IP not in p or TCP not in p:
            continue

        ip = p[IP]
        tcp = p[TCP]

        if tcp.dport == 443:
            clave = (ip.src, tcp.sport, ip.dst, tcp.dport)
            direccion = 1
        elif tcp.sport == 443:
            clave = (ip.dst, tcp.dport, ip.src, tcp.sport)
            direccion = -1
        else:
            continue

        if len(flujos[clave]) < 10:
            flujos[clave].append(
                (float(p.time), len(p), direccion)
            )

filas = []

for numero, (clave, paquetes) in enumerate(flujos.items(), 1):
    for n in (5, 10):
        if len(paquetes) < n:
            continue

        ventana = paquetes[:n]
        tiempos = [x[0] for x in ventana]
        tamanos = [x[1] for x in ventana]
        direcciones = [x[2] for x in ventana]

        filas.append({
            "sesion": args.sesion,
            "flujo": numero,
            "ventana": n,
            "duracion_ventana": round(tiempos[-1] - tiempos[0], 6),
            "bytes_cliente": sum(
                t for t, d in zip(tamanos, direcciones) if d == 1
            ),
            "bytes_servidor": sum(
                t for t, d in zip(tamanos, direcciones) if d == -1
            ),
            "paquetes_cliente": direcciones.count(1),
            "paquetes_servidor": direcciones.count(-1),
            "tamano_promedio": round(sum(tamanos) / n, 2),
            "etiqueta": args.etiqueta
        })

columnas = [
    "sesion", "flujo", "ventana", "duracion_ventana",
    "bytes_cliente", "bytes_servidor",
    "paquetes_cliente", "paquetes_servidor",
    "tamano_promedio", "etiqueta"
]

salida = Path(args.salida)
salida.parent.mkdir(parents=True, exist_ok=True)

with open(salida, "w", newline="") as archivo:
    writer = csv.DictWriter(archivo, fieldnames=columnas)
    writer.writeheader()
    writer.writerows(filas)

print("Conexiones identificadas:", len(flujos))
print("Ventanas exportadas:", len(filas))
print("Archivo generado:", salida)
