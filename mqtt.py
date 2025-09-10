from __future__ import annotations

__all__ = ["MqttClient"]

import asyncio
import logging
from dataclasses import dataclass, field
from threading import Event
from typing import Literal, Optional

import paho.mqtt.client as mqtt

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

ch = logging.StreamHandler()
ch.setLevel(logging.DEBUG)

formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")

ch.setFormatter(formatter)

if not logger.handlers:
    logger.addHandler(ch)


@dataclass
class MqttClient:
    host: str
    port: int = 1883
    transport: Literal["websockets", "tcp"] = "websockets"
    username: Optional[str] = None
    password: Optional[str] = None
    client_id: str = ""
    subscribe_topic: Optional[str] = None
    subscribe_qos: Literal[0, 1, 2] = 2
    loop: Optional[asyncio.AbstractEventLoop] = None
    queue: asyncio.Queue[mqtt.MQTTMessage] = field(
        default_factory=asyncio.Queue,
        init=False,
    )

    def __post_init__(self):
        self.__client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,  # type:ignore
            client_id=self.client_id,
            transport=self.transport,
        )
        if self.transport == "websockets":
            self.__client.tls_set(None)
        self.__client.on_connect = self.on_connect
        self.__client.on_message = self.on_message
        if self.username and self.password:
            self.__client.username_pw_set(self.username, self.password)
        self.__connect_event = Event()

    def connect(self):
        """Uses the Mqtt client connect method and blocks until the client is connected"""
        logger.debug(
            f"Connecting to {self.host}:{self.port} with {self.transport} transport"
        )
        self.__client.connect(host=self.host, port=self.port)
        self.__client.loop_start()
        self.__connect_event.wait()
        if not self.__client.is_connected():
            raise RuntimeError(
                f"Connection to {self.host}:{self.port} was not successfull"
            )

    def disconnect(self):
        """Disconnects from the mqtt borker"""
        logger.info(f"Disconnecting from {self.host}:{self.port}")
        self.__client.disconnect()

    def subscribe(self, topic: str, qos: Literal[0, 1, 2] = 2):
        """
        Subscribe to an MQTT topic.

        Args:
            topic (str): The topic to subscribe to.
            qos (Literal[0, 1, 2], optional): The quality of service to use. Defaults to 2.

        Raises:
            RuntimeError: If the client is not connected.
        """
        logger.info(f"Subscribing to topic {topic}, with {qos=}")
        self.__client.subscribe(topic, qos=qos)

    def unsubscribe(self, topic: str):
        """
        Unsubscribe from an MQTT topic.

        Args:
            topic (str): The topic to unsubscribe from.

        Raises:
            RuntimeError: If the client is not connected.
        """
        logger.info(f"Unsubscribing from topic {topic}")
        self.unsubscribe(topic)

    def on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code != 0:
            logger.error(
                f"Failed to connect to {self.host}:{self.port}: {reason_code=}"
            )
            self.__connect_event.set()
            return

        logger.info(f"Connected to {self.host}:{self.port}")
        self.__connect_event.set()

        if self.subscribe_topic:
            logger.info(f"Subscribing to topic {self.subscribe_topic}")
            self.__client.subscribe(self.subscribe_topic, qos=self.subscribe_qos)
        else:
            logger.warning("No subscribe topic was provided")

    def on_message(self, client, obj, msg):
        # If asyncio loop is provided, put the mqtt message in the queue
        # logger.debug(f"Received mqtt message: {msg.payload} at {msg.topic}")
        if self.loop:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, msg)

    def publish(
        self,
        topic: str,
        payload: Optional[str] = None,
        qos: Literal[0, 1, 2] = 2,
        retain: bool = False,
        properties=None,
    ):
        """Publish a message on a topic.
        This causes a message to be sent to the broker and subsequently from the broker to any
        clients subscribing to matching topics.

            Args:
                topic (str): The topic to publish the message
                payload (str, optional): The payload to send. Defaults to None.
                qos (int, optional): The qos of the message. Defaults to 0.
                retain (bool, optional): Whether or not to set the retain flag. Defaults to False.
                properties (MQTT v5.0 only) the MQTT v5.0 properties to be included.
        """
        if not self.__client.is_connected():
            raise RuntimeError(f"Connection to {self.host}:{self.port} is closed")
        return self.__client.publish(topic, payload, qos, retain, properties)
