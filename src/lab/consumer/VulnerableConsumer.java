package lab.consumer;

import org.apache.activemq.ActiveMQConnectionFactory;

import javax.jms.Connection;
import javax.jms.Destination;
import javax.jms.Message;
import javax.jms.MessageConsumer;
import javax.jms.MessageListener;
import javax.jms.ObjectMessage;
import javax.jms.Session;
import java.util.Arrays;

/**
 * Reproduction of a vulnerable ActiveMQ consumer wiring.
 *
 * Models the common anti-pattern found in a shared messaging base library:
 *
 *   AmqConsumer.run():
 *       factory = new ActiveMQConnectionFactory(brokerUrl);
 *       factory.setTrustAllPackages(true);      <-- THE DEFECT
 *       conn = factory.createConnection();      <-- anonymous (no user/pass)
 *       ...consumer.setMessageListener(listener)
 *
 *   ObjectMessageListener.onMessage():
 *       entity = (T) ((ObjectMessage) msg).getObject();   <-- THE SINK
 *
 * Set SAFE=true to apply the recommended fix (setTrustedPackages allow-list)
 * and prove that it blocks the same payload.
 */
public class VulnerableConsumer {

    public static void main(String[] args) throws Exception {
        String brokerUrl = System.getenv().getOrDefault("BROKER_URL", "tcp://localhost:61616");
        String queue     = System.getenv().getOrDefault("QUEUE", "AppQueue");
        boolean safe     = Boolean.parseBoolean(System.getenv().getOrDefault("SAFE", "false"));

        ActiveMQConnectionFactory factory = new ActiveMQConnectionFactory(brokerUrl);

        if (safe) {
            // ---- RECOMMENDED FIX ----
            // Only the DTOs actually exchanged are allowed to deserialize.
            factory.setTrustedPackages(Arrays.asList("java.lang", "java.util", "com.example.app"));
            System.out.println("[consumer] MODE = SAFE  -> setTrustedPackages([java.lang, java.util, com.example.app])");
        } else {
            // ---- VULNERABLE (the shipped-as-is behaviour) ----
            factory.setTrustAllPackages(true);
            System.out.println("[consumer] MODE = VULNERABLE -> setTrustAllPackages(true)  (as in the base AmqConsumer.run)");
        }

        Connection connection = factory.createConnection();   // anonymous, mirrors the vulnerable code
        connection.start();
        Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
        Destination destination = session.createQueue(queue);
        MessageConsumer consumer = session.createConsumer(destination);

        consumer.setMessageListener(new ObjectMessageHandler());

        System.out.println("[consumer] subscribed to queue '" + queue + "' at " + brokerUrl);
        System.out.println("[consumer] waiting for messages... (the object-message listener path)");
        Thread.currentThread().join();
    }

    /** Mirrors a typical ObjectMessageListener.handleMessage(). */
    static class ObjectMessageHandler implements MessageListener {
        @Override
        public void onMessage(Message msg) {
            try {
                if (!(msg instanceof ObjectMessage)) {
                    System.out.println("[consumer] non-object message, ignoring");
                    return;
                }
                System.out.println("[consumer] message arrived, calling ObjectMessage.getObject() ...");
                // ===== THE SINK — the ObjectMessageListener getObject() call =====
                Object logEnt = ((ObjectMessage) msg).getObject();
                // =================================================================
                System.out.println("[consumer] getObject() returned: " +
                        (logEnt == null ? "null" : logEnt.getClass().getName()));
            } catch (Throwable ex) {
                // A real consumer often swallows this into LOGGER.error; we print it so the
                // SAFE-mode rejection is visible.
                System.out.println("[consumer] getObject() THREW: " + ex.getClass().getName() + ": " + ex.getMessage());
            }
        }
    }
}
