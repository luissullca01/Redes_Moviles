import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

import joblib
import pandas as pd

base = Path.home() / "DoH-Lab"

parser = argparse.ArgumentParser()
parser.add_argument("pcap", help="Archivo PCAP a analizar")
args = parser.parse_args()

pcap = Path(args.pcap).expanduser()

if not pcap.is_file():
    sys.exit("ERROR: El archivo PCAP no existe")

print("=== PROTOTIPO DE CLASIFICACION DoH ===")
print("Captura:", pcap)

with tempfile.TemporaryDirectory() as temporal:
    salida = Path(temporal) / "ventanas.csv"

    subprocess.run([
        sys.executable,
        str(base / "modelo/extraer_ventanas.py"),
        str(pcap),
        "--sesion", "prueba",
        "--etiqueta", "0",
        "--salida", str(salida)
    ], check=True)

    datos = pd.read_csv(salida)

    for ventana in [5, 10]:
        ruta_modelo = base / "modelo" / f"detector_{ventana}_paquetes.pkl"
        paquete = joblib.load(ruta_modelo)

        modelo = paquete["modelo"]
        columnas = paquete["caracteristicas"]

        muestra = datos[datos["ventana"] == ventana].copy()

        print(f"\n=== ANALISIS CON {ventana} PAQUETES ===")

        if muestra.empty:
            print("No hay suficientes paquetes")
            continue

        predicciones = modelo.predict(muestra[columnas])

        muestra["prediccion"] = predicciones

        print("Conexiones analizadas:", len(muestra))
        print("Predicciones legitimas:",
              int((predicciones == 0).sum()))
        print("Predicciones anomalas:",
              int((predicciones == 1).sum()))

        print("\nPrimeros resultados:")

        for _, fila in muestra.head(5).iterrows():
            resultado = (
                "ANOMALO SIMULADO"
                if fila["prediccion"] == 1
                else "LEGITIMO"
            )

            print(f"Flujo {int(fila['flujo'])}: {resultado}")

print("\nCLASIFICACION PRELIMINAR FINALIZADA")
