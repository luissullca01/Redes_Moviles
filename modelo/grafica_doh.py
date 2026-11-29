import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

base = Path.home() / "DoH-Lab"
archivo = base / "dataset/procesado/dataset_legitimo_inicial.csv"

datos = pd.read_csv(archivo)

conexiones = range(1, len(datos) + 1)

plt.figure(figsize=(11, 6))

plt.plot(conexiones, datos["orig_bytes"],
         marker="o", label="Bytes enviados")

plt.plot(conexiones, datos["resp_bytes"],
         marker="s", label="Bytes recibidos")

plt.title("Análisis de tráfico DoH legítimo - Prototipo experimental")
plt.xlabel("Número de conexión")
plt.ylabel("Bytes")
plt.xticks(list(conexiones))
plt.grid(True, alpha=0.3)
plt.legend()
plt.tight_layout()

salida = base / "modelo/grafica_doh_legitimo.png"
plt.savefig(salida, dpi=200)

print("Gráfica generada correctamente:")
print(salida)

plt.show()
