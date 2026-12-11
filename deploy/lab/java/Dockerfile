# A JDK with the RMI registry on 1099 (BBL-TCP-0011) and a JVM listening for a debugger on 5005 (BBL-TCP-0012).
FROM eclipse-temurin:21-jdk-alpine
COPY Idle.java /Idle.java
CMD ["sh", "-c", "rmiregistry 1099 & exec java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005 /Idle.java"]
