from pathlib import Path
from collections import defaultdict
from statistics import mean, pstdev
from scapy.all import sniff, IP, TCP, get_if_list, get_if_addr
import pandas as pd
import joblib
import time

BASE = Path(__file__).resolve().parent.parent

SERVIDOR = "192.168.50.10"
CLIENTE = "192.168.50.20"

modelos = {}

for n in [5, 10]:
    ruta = BASE / "modelo" / f"detector_balanceado_{n}_paquetes.pkl"
    modelos[n] = joblib.load(ruta)

flujos = defaultdict(list)
vistos = set()

print("=== MONITOR EXPERIMENTAL DoH EN VIVO ===")
print("Servidor:", SERVIDOR)
print("Cliente:", CLIENTE)
print("Modelos cargados: 5 y 10 segmentos")

def procesar(p):
    if IP not in p or TCP not in p:
        return

    ip = p[IP]
    tcp = p[TCP]

    if (
        ip.src == CLIENTE
        and ip.dst == SERVIDOR
        and tcp.dport == 443
    ):
        puerto = int(tcp.sport)
        direccion = 1

    elif (
        ip.src == SERVIDOR
        and ip.dst == CLIENTE
        and tcp.sport == 443
    ):
        puerto = int(tcp.dport)
        direccion = -1
    else:
        return

    carga = len(bytes(tcp.payload))

    if carga == 0:
        return

    clave = (puerto, direccion, int(tcp.seq), carga)

    if clave in vistos:
        return

    vistos.add(clave)

    flujos[puerto].append(
        (float(p.time), direccion, carga)
    )

    # Mantener la misma exclusion provisional
    # utilizada en el entrenamiento.
    datos = flujos[puerto][3:]

    for n in [5, 10]:
        if len(datos) < n or len(datos) % n != 0:
            continue

        bloque = datos[-n:]

        tiempos = [x[0] for x in bloque]
        tamanos = [x[2] for x in bloque]

        cliente = [x[2] for x in bloque if x[1] == 1]
        servidor = [x[2] for x in bloque if x[1] == -1]

        intervalos = [
            max(0, tiempos[i] - tiempos[i-1])
            for i in range(1, len(tiempos))
        ]

        caracteristicas = {
            "duracion_ventana": max(
                0, tiempos[-1] - tiempos[0]
            ),
            "bytes_cliente": sum(cliente),
            "bytes_servidor": sum(servidor),
            "paquetes_cliente": len(cliente),
            "paquetes_servidor": len(servidor),
            "tamano_promedio": mean(tamanos),
            "desviacion_tamano": pstdev(tamanos),
            "intervalo_promedio": mean(intervalos)
        }

        paquete = modelos[n]
        modelo = paquete["modelo"]

        X = pd.DataFrame([caracteristicas])[
            paquete["caracteristicas"]
        ]

        clases = list(modelo.classes_)
        indice = clases.index(1)

        probabilidad = modelo.predict_proba(X)[0][indice]
        prediccion = int(probabilidad >= 0.5)

        estado = (
            "CODIFICADO EXPERIMENTAL"
            if prediccion == 1
            else "LEGITIMO"
        )

        print(
            f"\n[VENTANA EN VIVO] Puerto: {puerto}"
            f"\nSegmentos analizados: {n}"
            f"\nVentana: {len(datos)//n}"
            f"\nClasificacion: {estado}"
            f"\nProbabilidad clase 1: {probabilidad:.3f}"
        , flush=True)

interfaces = [
    nombre for nombre in get_if_list()
    if get_if_addr(nombre) == SERVIDOR
]

if not interfaces:
    raise SystemExit(
        "No se encontro la interfaz con IP " + SERVIDOR
    )

interfaz = interfaces[0]

print("Interfaz:", interfaz)
print("Esperando trafico DoH...")
print("Para detener: Ctrl+C")

try:
    sniff(
        iface=interfaz,
        prn=procesar,
        store=False
    )
except KeyboardInterrupt:
    print("\nMONITOREO FINALIZADO")
