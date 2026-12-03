import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import KMeans
import os
# Iram Jimenez NC = 0079
# Creamos la carpeta 'datos' si no existe
os.makedirs("datos", exist_ok=True)
# Simulamos datos de 12 clientes de una tienda en línea
# Ejercicio No 31: Detección de perfiles de tráfico de red (Ciberseguridad)
datos_trafico_red = {
    "IP_Origen": [f"192.168.1.{i}" for i in range(10, 22)],
    "Paquetes_Por_Seg": [50, 65, 45, 70, 9500, 11000, 10200, 12000, 800, 950, 750, 900],
    "Puertos_Distintos": [2, 3, 2, 4, 150, 200, 180, 220, 12, 15, 10, 14],
    "Comportamiento": ["Navegación Web", "Correo", "Navegación Web", "Ofimática", "Ataque DDoS", "Escaneo Puertos", "Ataque DDoS", "Botnet", "Streaming 4K", "Videollamada", "Descarga", "Streaming 4K"]
}



df = pd.DataFrame(datos_trafico_red)
df.to_csv("datos/compras_clientes.csv", index=False)
print("--- DATOS ORIGINALES DE CLIENTES ---")
print(df.head(6))
# Seleccionamos solo las variables numéricas para entrenar el modelo
X = df[["Paquetes_Por_Seg", "Puertos_Distintos"]]

# Estandarizamos los datos (Media = 0, Desviación estándar = 1)
scaler = StandardScaler()
X_escalado = scaler.fit_transform(X)

# Definimos 3 grupos (clusters) de tráfico de red
modelo_kmeans = KMeans(n_clusters=3, random_state=42, n_init=10)

# Entrenamos el modelo y asignamos cada IP a un grupo
df["Segmento"] = modelo_kmeans.fit_predict(X_escalado)

print("\n--- IPS AGRUPADAS POR EL MODELO ---")
print(df[["IP_Origen", "Paquetes_Por_Seg", "Puertos_Distintos", "Segmento"]])

# Diccionario de acciones estratégicas por segmento detectado
# (Con random_state=42 y estos datos: 0 = Tráfico Normal, 1 = Ataque/Anomalía, 2 = Multimedia/Alto)
catalogo_acciones = {
    0: "Tráfico Normal: Permitir acceso estándar",
    1: "Alerta Crítica (Posible DDoS/Botnet): Bloquear IP en Firewall",
    2: "Tráfico Alto Legítimo: Aplicar control de ancho de banda (QoS)",
}

# Mapeamos la acción según el segmento asignado
df["Accion_Recomendada"] = df["Segmento"].map(catalogo_acciones)

print("\n--- SISTEMA DE DETECCIÓN ACTIVO ---")
for _, fila in df.iterrows():
  print(
      f"IP {fila['IP_Origen']} ({fila['Comportamiento']} - Grupo"
      f" {fila['Segmento']}) -> Acción: {fila['Accion_Recomendada']}"
  )

plt.figure(figsize=(9, 6))
sns.scatterplot(
    data=df,
    x="Puertos_Distintos",
    y="Paquetes_Por_Seg",
    hue="Segmento",
    palette="viridis",
    s=150,
)

plt.title(
    "Segmentación de Tráfico de Red para Detección de Anomalías", fontsize=14
)
plt.xlabel("Puertos Distintos Consultados", fontsize=11)
plt.ylabel("Paquetes por Segundo (pps)", fontsize=11)
plt.legend(title="Clúster Asignado")
plt.grid(True, linestyle="--", alpha=0.5)
plt.tight_layout()
plt.show()
print("Iram Jimenez NC = 0079")