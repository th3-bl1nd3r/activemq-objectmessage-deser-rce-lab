# ActiveMQ `ObjectMessage` deserialization RCE — reproduction lab

A self-contained, containerized lab that demonstrates a classic Java
deserialization RCE: an ActiveMQ consumer that deserializes attacker-controlled
`ObjectMessage`s with **no type filtering**.

> ⚠️ For education and authorized security testing only. Everything runs
> locally in throwaway Docker containers. The default "exploit" payload is
> benign — it writes a marker file and prints a banner. No reverse shells, no
> external callbacks.

---

## What this reproduces

The bug, in one sentence: an ActiveMQ consumer deserializes attacker-controlled
`ObjectMessage`s with **no type filtering**, because the client factory calls
`setTrustAllPackages(true)`, and a deserialization gadget (`c3p0`) is on the
classpath → **remote code execution** as the consumer process.

### The vulnerable pattern

| Lab component | The anti-pattern it models |
|---|---|
| `setTrustAllPackages(true)` in `VulnerableConsumer` | a base messaging library's `AmqConsumer.run()` |
| anonymous `factory.createConnection()` | no `setUserName`/`setPassword` — broker accepts unauthenticated producers |
| `((ObjectMessage) msg).getObject()` sink | any `ObjectMessageListener`-style handler |
| queue `AppQueue` | any queue an object-message listener consumes |

Any listener that deserializes an `ObjectMessage` via `getObject()` under a
trust-all client is vulnerable; listeners that consume `TextMessage`/String
payloads with fixed-type parsing are not.

---

## Requirements

- Docker + Docker Compose
- Nothing else — the build compiles inside a `temurin:8-jdk` container.

## Run it

```bash
# 1) Reproduce the RCE (VULNERABLE mode)
make demo

# 2) Prove the recommended fix blocks the identical payload
make demo-fixed

# teardown
make clean
```

### Expected result — `make demo`

```
####################################################################
#  ARBITRARY CODE EXECUTED FROM INSIDE getObject() DESERIALIZATION #
...
==================== VERDICT ====================
  >>> VULNERABILITY CONFIRMED: attacker code executed inside the consumer.
  | ===== RCE PROOF: code executed during ObjectMessage.getObject() =====
  | whoami      : root
  | ...
=================================================
```

The marker file also appears on the host at `output/marker.txt` — written by a
gadget the attacker sent over the wire, executed inside the consumer process.

### Expected result — `make demo-fixed`

```
[consumer] MODE = SAFE  -> setTrustedPackages([java.lang, java.util, com.example.app])
[consumer] getObject() THREW: java.lang.ClassNotFoundException: ... evil.PwnGadget ... not trusted
  >>> NOT exploited: no marker file.
```

Same broker, same attacker, same payload — the only change is
`setTrustAllPackages(true)` → `setTrustedPackages([...])`. That single line is
the fix.

---

## Two levels of proof

**Level 1 (this lab, default).** A custom `Serializable` gadget whose
`readObject()` runs a command. Proves two things unambiguously:
1. `getObject()` is a **code-execution** sink (arbitrary `readObject` runs), and
2. `setTrustAllPackages(true)` is the exact control that lets a non-JMS class
   through — flipping it to `setTrustedPackages([...])` blocks the attack.

Level 1 shares the gadget class with the consumer. One could object: *"an
attacker can't put a class on our classpath."*

**Level 2 (the c3p0 chain).** Uses **only jars already on the classpath**
(`c3p0-0.9.1.2.jar`) as the gadget, so the attacker needs *no* class on the
consumer — the real-world condition. This variant lives under `level2/`
(`level2/lab/attacker/AttackerC3P0.java` + `level2/deserlab/Exploit.java`) and
is compiled manually because it needs the
[ysoserial](https://github.com/frohoff/ysoserial) jar (see below) — it is kept
out of the default `make demo` build so the lab stays self-contained.

---

## Third-party jars

`libs/` ships the two runtime jars needed to build and run the lab
(`activemq-all-5.14.0.jar`, `c3p0-0.9.1.2.jar`).

The Level-2 chain also needs **ysoserial**, which is large (~59 MB) and is *not*
committed. Download it into `libs/` before running the c3p0 variant:

```bash
# grab a prebuilt ysoserial jar (or build from https://github.com/frohoff/ysoserial)
curl -L -o libs/ysoserial-all.jar \
  https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar
```

---

## Remediation

1. Replace `setTrustAllPackages(true)` with `setTrustedPackages([...])` limited
   to the DTOs actually exchanged — **or** migrate these queues to JSON
   `TextMessage` with fixed-type parsing.
2. Require broker authentication; network-restrict who can publish.
3. Remove `c3p0` (and other known gadget libraries) from the classpath if unused.

See `make demo-fixed` for a working demonstration of fix #1.
