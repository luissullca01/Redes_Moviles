from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime
from statistics import mean, pstdev

import joblib
import pandas as pd
from scapy.all import IP, TCP, sniff, get_if_list, get_if_addr

BASE = Path(__file__).resolve().parent.parent
CLIENTE = "192.168.50.20"
SERVIDOR = "192.168.50.10"

VERDE = "\033[92m"
ROJO = "\033[91m"
CIAN = "\033[96m"
AMARILLO = "\033[93m"
NEGRITA = "\033[1m"
RESET = "\033[0m"

modelos = {}

for n in (5, 10):
    archivo = BASE / "modelo" / f"detector_balanceado_{n}_paquetes.pkl"

    if not archivo.is_file():
        raise SystemExit(f"Falta el modelo: {archivo}")

    modelos[n] = joblib.load(archivo)

interfaces = [
    i for i in get_if_list()
    if get_if_addr(i) == SERVIDOR
]

if not interfaces:
    raise SystemExit(f"No se encontro la interfaz de {SERVIDOR}")

interfaz = interfaces[0]

flujos = defaultdict(list)
vistos = set()
historial = deque(maxlen=8)
conteos = {5: [0, 0], 10: [0, 0]}


def estado(prediccion):
    if prediccion == 0:
        return f"{VERDE}LEGITIMO{RESET}"
    return f"{ROJO}CODIFICADO EXPERIMENTAL{RESET}"


def mostrar():
    print("\033[2J\033[H", end="")

    print(f"{NEGRITA}{CIAN}=============================================={RESET}")
    print(f"{NEGRITA}{CIAN}      DETECTOR DoH EN VIVO - RANDOM FOREST{RESET}")
    print(f"{NEGRITA}{CIAN}=============================================={RESET}")

    print(f"Servidor: {SERVIDOR}:443 | Cliente: {CLIENTE}")
    print(f"Interfaz: {interfaz} | Modelos: 5 y 10 segmentos")
    print(f"{AMARILLO}Estado: MONITOREANDO TRAFICO HTTPS{RESET}")
    print("-" * 46)

    if historial:
        ultimo = historial[-1]

        print(f"{NEGRITA}ULTIMA PREDICCION{RESET}")
        print(
            f"Hora: {ultimo['hora']} | "
            f"Puerto TCP: {ultimo['puerto']}"
        )
        print(
            f"Modelo: {ultimo['n']} segmentos | "
            f"Ventana: {ultimo['ventana']}"
        )

        print(f"Resultado: {estado(ultimo['pred'])}")
        print(
            f"Puntuacion clase codificada: "
            f"{ultimo['score']:.3f}"
        )
    else:
        print("Esperando la primera ventana con datos...")

    print("-" * 46)

    total = sum(sum(x) for x in conteos.values())
    print(f"Ventanas analizadas: {total}")

    for n in (5, 10):
        print(
            f"Modelo {n:>2}: "
            f"legitimas={conteos[n][0]} | "
            f"codificadas={conteos[n][1]}"
        )

    print("-" * 46)
    print(f"{NEGRITA}ULTIMAS 8 PREDICCIONES{RESET}")
    print("Hora      Puerto   Modelo  Ventana  Clase  Puntuacion")

    for h in reversed(historial):
        if h["pred"] == 0:
            clase = f"{VERDE}LEG{RESET}"
        else:
            clase = f"{ROJO}COD{RESET}"

        print(
            f"{h['hora']}  "
            f"{h['puerto']:<7}  "
            f"{h['n']:<6}  "
            f"{h['ventana']:<7}  "
            f"{clase}    {h['score']:.3f}"
        )

    print("-" * 46)
    print(
        "Ctrl+C para detener el monitor "
        "(sin apagar servidor).",
        flush=True
    )


def procesar(paquete):
    if IP not in paquete or TCP not in paquete:
        return

    ip = paquete[IP]
    tcp = paquete[TCP]

    if (
        ip.src == CLIENTE
        and ip.dst == SERVIDOR
        and tcp.dport == 443
    ):
        puerto, direccion = int(tcp.sport), 1

    elif (
        ip.src == SERVIDOR
        and ip.dst == CLIENTE
        and tcp.sport == 443
    ):
        puerto, direccion = int(tcp.dport), -1

    else:
        return

    carga = len(bytes(tcp.payload))

    if carga == 0:
        return

    clave = (
        puerto,
        direccion,
        int(tcp.seq),
        carga
    )

    if clave in vistos:
        return

    vistos.add(clave)

    flujos[puerto].append((
        float(paquete.time),
        direccion,
        carga
    ))

    # Misma heuristica provisional del entrenamiento
    datos = flujos[puerto][3:]

    for n in (5, 10):
        if len(datos) < n or len(datos) % n != 0:
            continue

        bloque = datos[-n:]

        tiempos = [p[0] for p in bloque]
        tamanos = [p[2] for p in bloque]

        cliente = [
            p[2] for p in bloque
            if p[1] == 1
        ]

        servidor = [
            p[2] for p in bloque
            if p[1] == -1
        ]

        intervalos = [
            max(0, tiempos[i] - tiempos[i-1])
            for i in range(1, len(tiempos))
        ]

        features = {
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

        paquete_modelo = modelos[n]
        modelo = paquete_modelo["modelo"]

        X = pd.DataFrame([features])[
            paquete_modelo["caracteristicas"]
        ]

        indice_clase_1 = list(modelo.classes_).index(1)

        score = float(
            modelo.predict_proba(X)[0][indice_clase_1]
        )

        prediccion = int(score >= 0.5)

        conteos[n][prediccion] += 1

        historial.append({
            "hora": datetime.now().strftime("%H:%M:%S"),
            "puerto": puerto,
            "n": n,
            "ventana": len(datos) // n,
            "pred": prediccion,
            "score": score
        })

        mostrar()


mostrar()

try:
    sniff(
        iface=interfaz,
        prn=procesar,
        store=False
    )

except KeyboardInterrupt:
    print("\nMONITOR DETENIDO")
