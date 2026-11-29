# Diagrama de flujo de la implementación

```mermaid
flowchart TD
  A[Iniciar ensayo] --> B[Kali: seleccionar modo y semilla]
  B --> C[Construir consultas DNS en peticiones HTTPS]
  C --> D[Ubuntu: servidor DoH responde solicitudes]
  C --> E[Ubuntu: Scapy captura trafico TCP 443]
  D --> E
  E --> F[Filtrar IP del cliente y servidor]
  F --> G[Descartar segmentos sin carga y duplicados]
  G --> H[Excluir 3 primeros segmentos con carga: heuristica]
  H --> I[Ventanas independientes de 5 y 10 segmentos]
  I --> J[Calcular 8 caracteristicas]
  J --> K[Random Forest del tamano correspondiente]
  K --> L{Puntuacion clase codificada >= 0.5}
  L -->|Si| M[Prediccion codificado experimental]
  L -->|No| N[Prediccion no codificado]
  M --> O[Monitor visual]
  N --> O
```

El servidor HTTPS tiene acceso al mensaje DNS tras terminar TLS. En cambio, el detector observa los **metadatos externos** de la comunicación y no descifra su contenido. No se ha validado detección de ataques reales.
