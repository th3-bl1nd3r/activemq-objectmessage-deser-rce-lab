package lab.broker;

import org.apache.activemq.broker.BrokerService;

/**
 * Minimal stand-in for the ActiveMQ broker the target service talks to.
 *
 * Runs the real broker code (activemq-all-5.14.0.jar).
 * Note: ActiveMQ 5.14.0 ships with server-side deserialization hardening OFF
 * for the classic broker; the actual protection that matters is on the CLIENT
 * (consumer) side via setTrustAllPackages(...). This broker is deliberately
 * "dumb": it just relays whatever ObjectMessage bytes a producer sends, exactly
 * like a real broker an attacker with network access could publish to.
 */
public class BrokerMain {
    public static void main(String[] args) throws Exception {
        String bind = System.getenv().getOrDefault("BROKER_BIND", "tcp://0.0.0.0:61616");

        BrokerService broker = new BrokerService();
        broker.setPersistent(false);
        broker.setUseJmx(false);
        broker.setBrokerName("lab-broker");
        broker.addConnector(bind);
        broker.start();
        broker.waitUntilStarted();

        System.out.println("[broker] ActiveMQ 5.14.0 broker up, listening on " + bind);
        System.out.println("[broker] (anonymous producers accepted — mirrors the anonymous createConnection() in the consumer)");

        // keep the JVM alive
        Thread.currentThread().join();
    }
}
