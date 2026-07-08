# Java 8 to match the era of the jars used (ActiveMQ 5.14.0 / c3p0 0.9.1.2, ~2016).
# Running under the same major version the target uses avoids masking or
# introducing behaviour that would not occur in production.
FROM eclipse-temurin:8-jdk

WORKDIR /lab

# The ActiveMQ + c3p0 jars the target ships
COPY libs ./libs
COPY src ./src

# Compile everything against the real ActiveMQ + c3p0 classpath
RUN mkdir -p out \
 && find src -name '*.java' > sources.txt \
 && javac -cp "libs/*" -d out @sources.txt \
 && echo "build OK"

# marker output goes here (mounted to ./output on the host)
RUN mkdir -p /tmp/pwned
