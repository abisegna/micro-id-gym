package msc.idp;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/** The default Spring Authorization Server of Spring Boot: no custom beans; clients, user and port in application.properties. */
@SpringBootApplication
public class SpringAs {
	public static void main(String[] args) {
		SpringApplication.run(SpringAs.class, args);
	}
}
