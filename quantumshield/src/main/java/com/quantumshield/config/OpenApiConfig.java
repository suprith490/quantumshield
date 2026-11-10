package com.quantumshield.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

// This class describes the API to Swagger: its title, and — most importantly —
// that most endpoints expect a "Bearer <token>" Authorization header. Declaring
// that ONE TIME here is what makes the "Authorize" button appear in the UI,
// instead of you manually adding an Authorization header to every request.
@Configuration
public class OpenApiConfig {

    private static final String BEARER_SCHEME_NAME = "bearerAuth";

    @Bean
    public OpenAPI quantumShieldOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("QuantumShield API")
                        .description("Quantum-safe secure communication and cryptography platform")
                        .version("v1"))
                // Tells Swagger UI: "every endpoint is secured with this scheme
                // by default." Individual @SecurityRequirements on a controller
                // method can still override this for public endpoints if needed.
                .addSecurityItem(new SecurityRequirement().addList(BEARER_SCHEME_NAME))
                .components(new Components()
                        .addSecuritySchemes(BEARER_SCHEME_NAME, new SecurityScheme()
                                .name(BEARER_SCHEME_NAME)
                                .type(SecurityScheme.Type.HTTP)
                                .scheme("bearer")
                                .bearerFormat("JWT")
                        )
                );
    }
}
