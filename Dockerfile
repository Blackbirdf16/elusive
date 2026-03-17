FROM maven:3.9-eclipse-temurin-17

WORKDIR /app

COPY . .

RUN mvn -f log4shell-sbom-lab/pom.xml package


CMD ["java","-cp","target/log4shell-demo-1.0.jar","com.example.App"]