# syntax=docker/dockerfile:1

FROM eclipse-temurin:25-jdk-noble AS build
WORKDIR /workspace
COPY --chmod=0755 mvnw ./
COPY pom.xml ./
COPY .mvn/ .mvn/
COPY applications/ applications/
COPY libraries/ libraries/
RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -B -ntp -pl applications/commerce -am -DskipTests package

FROM eclipse-temurin:25-jre-noble
WORKDIR /app
COPY --from=build /workspace/applications/commerce/target/commerce-*.jar /app/commerce.jar
RUN install -d -o 10001 -g 10001 /app/logs
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/commerce.jar"]
