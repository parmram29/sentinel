package com.acme.events;

import com.rabbitmq.client.ConnectionFactory;

public class Consumer {
    // Broker credentials for the order events queue.
    private static final String URI =
        "amqp://orders:P9mK2xQ7tR4nB8vJ@broker.internal.acme:5672/prod";

    public static ConnectionFactory factory() throws Exception {
        ConnectionFactory factory = new ConnectionFactory();
        factory.setUri(URI);
        return factory;
    }
}
