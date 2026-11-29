import pandas as pd
import joblib
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

base = Path.home() / "DoH-Lab"
procesado = base / "dataset/procesado"
modelos = base / "modelo"
modelos.mkdir(parents=True, exist_ok=True)

archivos = [
    procesado / "doh_temprano_google_sesion_04.csv",
    procesado / "tunel_simulado_google_01_limpio.csv"
]

datos = pd.concat(
    [pd.read_csv(ruta) for ruta in archivos],
    ignore_index=True
)

caracteristicas = [
    "duracion_ventana",
    "bytes_cliente",
    "bytes_servidor",
    "paquetes_cliente",
    "paquetes_servidor",
    "tamano_promedio"
]

print("=== DATASET EXPERIMENTAL ===")
print("Registros:", len(datos))
print("Etiquetas:", datos["etiqueta"].value_counts().to_dict())

for ventana in [5, 10]:
    df = datos[datos["ventana"] == ventana].copy()

    assert not df[caracteristicas].isna().any().any()

    # Separar por conexion para evitar mezclar sus registros
    grupos = df[["sesion", "flujo", "etiqueta"]].drop_duplicates()

    entrenamiento, prueba = train_test_split(
        grupos,
        test_size=0.30,
        random_state=42,
        stratify=grupos["etiqueta"]
    )

    clave_entrenamiento = set(
        zip(entrenamiento["sesion"], entrenamiento["flujo"])
    )

    mascara = [
        (s, f) in clave_entrenamiento
        for s, f in zip(df["sesion"], df["flujo"])
    ]

    train = df.loc[mascara]
    test = df.loc[[not x for x in mascara]]

    modelo = RandomForestClassifier(
        n_estimators=100,
        max_depth=3,
        class_weight="balanced",
        random_state=42
    )

    modelo.fit(
        train[caracteristicas],
        train["etiqueta"]
    )

    predicciones = modelo.predict(test[caracteristicas])

    print(f"\n=== MODELO DE {ventana} PAQUETES ===")
    print("Entrenamiento:", len(train))
    print("Prueba:", len(test))

    print("\nMatriz de confusion:")
    print(confusion_matrix(
        test["etiqueta"], predicciones, labels=[0, 1]
    ))

    print("\nMetricas preliminares:")
    print(classification_report(
        test["etiqueta"],
        predicciones,
        labels=[0, 1],
        zero_division=0
    ))

    archivo_modelo = modelos / f"detector_{ventana}_paquetes.pkl"

    joblib.dump({
        "modelo": modelo,
        "caracteristicas": caracteristicas,
        "ventana": ventana
    }, archivo_modelo)

    print("Modelo guardado:", archivo_modelo)

print("\nENTRENAMIENTO PRELIMINAR FINALIZADO")
