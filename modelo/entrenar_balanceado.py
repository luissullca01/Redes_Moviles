from pathlib import Path
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

BASE = Path.home() / "DoH-Lab"

DATOS = BASE / "dataset/procesado/balanceadas_150.csv"
MODELOS = BASE / "modelo"
RESULTADOS = BASE / "resultados"

RESULTADOS.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(DATOS)

CARACTERISTICAS = [
    "duracion_ventana",
    "bytes_cliente",
    "bytes_servidor",
    "paquetes_cliente",
    "paquetes_servidor",
    "tamano_promedio",
    "desviacion_tamano",
    "intervalo_promedio"
]

ENTRENAMIENTO = [301, 302, 303, 304]
PRUEBA = [305, 306]

resultados = []
detalles = []
resumen_sesiones = []

print("=== ENTRENAMIENTO EXPERIMENTAL DoH ===")
print("Registros totales:", len(df))
print("Sesiones:", df["sesion"].nunique())
print("Semillas de entrenamiento:", ENTRENAMIENTO)
print("Semillas de evaluacion:", PRUEBA)

for ventana in [5, 10]:

    datos = df[df["ventana"] == ventana].copy()

    # Entrenamiento con longitudes controladas
    train = datos[
        datos["semilla"].isin(ENTRENAMIENTO)
        & datos["modo"].isin(["control", "codificado"])
    ].copy()

    # Evaluacion principal con sesiones no vistas
    test = datos[
        datos["semilla"].isin(PRUEBA)
        & datos["modo"].isin(["control", "codificado"])
    ].copy()

    # Evaluacion complementaria de legitimos cortos
    cortos = datos[
        datos["semilla"].isin(PRUEBA)
        & (datos["modo"] == "legitimo")
    ].copy()

    assert set(train["semilla"]).isdisjoint(
        set(test["semilla"])
    )

    assert set(train["etiqueta"]) == {0, 1}
    assert set(test["etiqueta"]) == {0, 1}

    modelo = RandomForestClassifier(
        n_estimators=200,
        max_depth=5,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )

    modelo.fit(
        train[CARACTERISTICAS],
        train["etiqueta"]
    )

    pred = modelo.predict(test[CARACTERISTICAS])

    matriz = confusion_matrix(
        test["etiqueta"],
        pred,
        labels=[0, 1]
    )

    print("\n" + "=" * 45)
    print(f"MODELO DE {ventana} SEGMENTOS")
    print("=" * 45)

    print("Registros entrenamiento:", len(train))
    print("Registros evaluacion:", len(test))

    print("\nMATRIZ DE CONFUSION:")
    print(matriz)

    print("\nMETRICAS:")
    print(classification_report(
        test["etiqueta"],
        pred,
        labels=[0, 1],
        target_names=["Legitimo largo", "Codificado"],
        digits=3,
        zero_division=0
    ))

    print("Falsas alarmas control:", matriz[0, 1])

    pred_cortos = modelo.predict(
        cortos[CARACTERISTICAS]
    )

    alarmas_cortos = int((pred_cortos == 1).sum())

    print("\nCONTROL COMPLEMENTARIO:")
    print("Legitimos cortos:", len(cortos))
    print("Falsas alarmas cortos:", alarmas_cortos)

    resultados.append({
        "ventana": ventana,
        "entrenamiento": len(train),
        "prueba_principal": len(test),
        "exactitud": accuracy_score(
            test["etiqueta"], pred
        ),
        "precision": precision_score(
            test["etiqueta"], pred, zero_division=0
        ),
        "recall": recall_score(
            test["etiqueta"], pred, zero_division=0
        ),
        "f1": f1_score(
            test["etiqueta"], pred, zero_division=0
        ),
        "falsas_alarmas_control": int(matriz[0, 1]),
        "falsas_alarmas_cortos": alarmas_cortos
    })

    evaluacion = pd.concat(
        [test, cortos], ignore_index=True
    )

    evaluacion["probabilidad"] = (
        modelo.predict_proba(
            evaluacion[CARACTERISTICAS]
        )[:, 1]
    )

    evaluacion["prediccion"] = (
        evaluacion["probabilidad"] >= 0.5
    ).astype(int)

    evaluacion["modelo_ventana"] = ventana

    detalles.append(evaluacion)

    sesiones = evaluacion.groupby(
        ["sesion", "semilla", "modo", "etiqueta"],
        as_index=False
    ).agg(
        probabilidad_media=("probabilidad", "mean"),
        ventanas=("prediccion", "size")
    )

    sesiones["prediccion"] = (
        sesiones["probabilidad_media"] >= 0.5
    ).astype(int)

    sesiones["modelo_ventana"] = ventana
    resumen_sesiones.append(sesiones)

    print("\nPREDICCIONES POR SESION:")
    print(sesiones[
        ["sesion", "ventanas",
         "probabilidad_media", "prediccion"]
    ].round(3).to_string(index=False))

    importancia = pd.Series(
        modelo.feature_importances_,
        index=CARACTERISTICAS
    ).sort_values(ascending=False)

    print("\nIMPORTANCIA DE CARACTERISTICAS:")
    print(importancia.round(4).to_string())

    ruta = MODELOS / (
        f"detector_balanceado_{ventana}_paquetes.pkl"
    )

    joblib.dump({
        "modelo": modelo,
        "caracteristicas": CARACTERISTICAS,
        "ventana": ventana,
        "semillas_entrenamiento": ENTRENAMIENTO
    }, ruta)

    print("\nModelo guardado:", ruta)

pd.DataFrame(resultados).to_csv(
    RESULTADOS / "metricas_balanceadas_151.csv",
    index=False
)

pd.concat(detalles).to_csv(
    RESULTADOS / "predicciones_balanceadas_151.csv",
    index=False
)

pd.concat(resumen_sesiones).to_csv(
    RESULTADOS / "sesiones_balanceadas_151.csv",
    index=False
)

print("\nENTRENAMIENTO BALANCEADO FINALIZADO")
print("Reportes guardados:", RESULTADOS)
