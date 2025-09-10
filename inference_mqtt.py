"""
inference_attack_type.py

Performs inference on network flow data using a Random Forest model that
predicts specific attack types (multi-class classification).

Artifacts required:
- AttackType_RandomForest.joblib
- encoder_attack.joblib
- selected_features_attack.joblib
"""

import asyncio
import datetime
import json
import logging
import os
import uuid
from collections import Counter

import joblib
import numpy as np
import pandas as pd
from confluent_kafka import Producer
import random

import mqtt

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

ch = logging.StreamHandler()
ch.setLevel(logging.DEBUG)

formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")

ch.setFormatter(formatter)

if not logger.handlers:
    logger.addHandler(ch)


def load_data(rows_to_load: int = 7000):
    # Load feature descriptions
    feature_names_path = os.path.join("data", "NUSW-NB15_features.xls")
    features_df = pd.read_csv(feature_names_path, encoding="ISO-8859-1")
    descriptions = dict(zip(features_df["Name"], features_df["Description"]))
    columns = features_df["Name"].tolist()

    csv_path = os.path.join("data", "UNSW-NB15_1.csv")
    df = pd.read_csv(csv_path, names=columns, header=None, nrows=rows_to_load)

    return df


def pre_process(df):
    selected_features = joblib.load("model_data/attack_selected_features.joblib")
    encoder = joblib.load("model_data/attack_encoder.joblib")
    categorical_features = ["state", "service", "proto"]

    encoded = encoder.transform(df[categorical_features])
    encoded_df = pd.DataFrame(
        encoded, columns=encoder.get_feature_names_out(categorical_features)
    )

    df_numeric = df.drop(columns=categorical_features).reset_index(drop=True)
    df_preprocessed = pd.concat([df_numeric, encoded_df], axis=1)

    # Add any missing selected features with default 0
    missing = [col for col in selected_features if col not in df_preprocessed.columns]
    for col in missing:
        df_preprocessed[col] = 0

    # Align final input
    X_input = df_preprocessed[selected_features]

    return X_input, selected_features


def predict(selected_features, attack_type: str):
    attack_type = attack_type.lower()  # normalize input to lowercase

    if attack_type not in ["dos", "shellcode"]:
        logger.error("Invalid attack type provided to predict.")
        return None, None, None, None, None

    # Load the corresponding CSV file based on attack_type
    csv_filename = f"data/{attack_type}.csv"  # e.g., 'dos.csv' or 'shellcode.csv'
    try:
        input_data = pd.read_csv(csv_filename)
    except FileNotFoundError:
        logger.error(f"CSV file '{csv_filename}' not found.")
        return None, None, None, None, None

    model = joblib.load("model_data/attack_RandomForest.joblib")
    predictions = model.predict(input_data)
    importances = model.feature_importances_
    top_indices = np.argsort(importances)[::-1][:10]
    top_features = [(selected_features[i], importances[i]) for i in top_indices]
    attack_counts = dict(Counter(predictions))

    return predictions, importances, top_features, attack_counts, input_data


def kafka_producer_init(
    bootstrap_servers="localhost:9092", kafka_pass="", kafka_user=""
):
    conf = {
        "bootstrap.servers": bootstrap_servers,
        "security.protocol": "SASL_SSL",
        "sasl.mechanisms": "PLAIN",
        "sasl.username": kafka_user,
        "sasl.password": kafka_pass,
        "ssl.ca.location": "ca-cert.pem",
    }
    producer = Producer(conf)
    return producer


def publish_to_kafka(producer, topic, message):
    producer.produce(topic, message.encode("utf-8"))
    producer.flush()


def post_process(predictions, input_data, producer=None, kafka_topic=None):
    model_metadata = joblib.load("model_data/attack_model_metadata.joblib")

    malicious_rows = []
    for i, pred in enumerate(predictions):
        if pred != "Normal":
            row_data = input_data.iloc[i].to_dict()
            row_data["Label"] = "anomaly"  # overwrite numeric label
            row_data["predicted_attack_type"] = pred
            malicious_rows.append(row_data)

    if not malicious_rows:
        return None

    if len(malicious_rows) > 50:
        start_idx = random.randint(0, len(malicious_rows) - 50)
        malicious_rows = malicious_rows[start_idx:start_idx + 50]

    bundle_id = f"bundle--{uuid.uuid4()}"
    created_time = datetime.datetime.now(datetime.UTC).isoformat()

    anomaly_objects = []
    for i, row in enumerate(malicious_rows):
        value_type = row.get("predicted_attack_type", "unknown")
        anomaly_objects.append(
            {
                "type": "anomalies",
                "spec_version": "2.1",
                "id": f"anomalies--{uuid.uuid4()}",
                "created": created_time,
                "modified": created_time,
                "value": str(row.get("sbytes", "")),
                "value_type": row.get("predicted_attack_type", "unknown"),
                "flow_id": f"flow-{i + 1}",
                "source_ip": row.get("srcip", ""),
                "source_port": str(row.get("sport", "")),
                "destination_ip": row.get("dstip", ""),
                "destination_port": str(row.get("dsport", "")),
                "flow_data": json.dumps(row),
                "label": "anomaly" if value_type == "Shellcode" else "label",
            }
        )

    model_object = {
        "type": "model-result",
        "spec_version": "2.1",
        "id": model_metadata.get("model_id", f"model--{uuid.uuid4()}"),
        "created": created_time,
        "modified": created_time,
        **model_metadata,
    }

    relationship_objects = [
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": created_time,
            "modified": created_time,
            "relationship_type": "indicates",
            "source_ref": model_object["id"],
            "target_ref": anomaly["id"],
        }
        for anomaly in anomaly_objects
    ]

    bundle = {
        "type": "bundle",
        "id": bundle_id,
        "testbed": "WINGS",
        "objects": anomaly_objects + [model_object] + relationship_objects,
    }

    if producer and kafka_topic:
        json_data = json.dumps(bundle)
        print(json_data)
        publish_to_kafka(producer, kafka_topic, json_data)
        return f"Published to Kafka topic '{kafka_topic}'"
    else:
        # fallback: return JSON string or save to file if you want
        return json.dumps(bundle, indent=4)


def run_inference(
    attack_type,
    kafka_bootstrap_servers="localhost:9092",
    kafka_user="",
    kafka_pass="",
    kafka_topic="attack_type_predictions",
):
    data_frame = load_data()
    inp, selected_feat = pre_process(df=data_frame)
    preds, imps, top_feats, attacks, inputs = predict(
        selected_features=selected_feat, attack_type=attack_type
    )

    if preds is None:
        return None

    producer = kafka_producer_init(
        bootstrap_servers=kafka_bootstrap_servers,
        kafka_pass=kafka_pass,
        kafka_user=kafka_user,
    )
    result = post_process(
        predictions=preds, input_data=inputs, producer=producer, kafka_topic=kafka_topic
    )

    return result


async def main():
    mqtt_host = os.environ.get("MQTT_HOST", "localhost")
    mqtt_port = int(os.environ.get("MQTT_PORT", 1883))
    mqtt_user = os.environ.get("MQTT_USER", "")
    mqtt_pass = os.environ.get("MQTT_PASS", "")
    mqtt_sub_topic = os.environ.get(
        "MQTT_SUB_TOPIC", "wingschariot/demo/rigourous/inference"
    )
    kafka_server = os.environ.get("KAFKA_SERVER", "localhost:9092")
    kafka_user = os.environ.get("KAFKA_USER", "")
    kafka_pass = os.environ.get("KAFKA_PASS", "")
    kafka_topic = os.environ.get("KAFKA_PUB_TOPIC", "attack_type_predictions")

    loop = asyncio.get_running_loop()
    mqtt_client = mqtt.MqttClient(
        host=mqtt_host,
        port=mqtt_port,
        transport="tcp",
        username=mqtt_user,
        password=mqtt_pass,
        subscribe_topic=mqtt_sub_topic,
        loop=loop,
    )
    mqtt_client.connect()

    while True:
        logger.info("Waiting for mqtt message")
        msg = await mqtt_client.queue.get()
        attack_type = msg.payload.decode("utf-8")
        logger.info(f"Received mqtt message: {attack_type}")
        result = await loop.run_in_executor(
            None,
            run_inference,
            attack_type,
            kafka_server,
            kafka_user,
            kafka_pass,
            kafka_topic,
        )
        logger.debug(f"{result=}")


if __name__ == "__main__":
    asyncio.run(main())
