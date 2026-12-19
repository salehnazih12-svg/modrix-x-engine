
FROM gradle:8.10.2-jdk17 AS build

WORKDIR /app

COPY . .

RUN gradle --no-daemon clean bootJar

FROM eclipse-temurin:17-jre

WORKDIR /app

COPY --from=build /app/build/libs/*.jar app.jar

ENV PORT=10000

EXPOSE 10000

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-jar", "app.jar"]
