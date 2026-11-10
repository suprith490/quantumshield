package com.quantumshield.config;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

/**
 * Translates a platform-style {@code DATABASE_URL} into the JDBC settings
 * Spring needs.
 *
 * Render (like Heroku and most PaaS providers) hands the database over as a
 * URI: {@code postgresql://user:password@host:5432/dbname}. That is not a
 * JDBC URL — the driver only understands {@code jdbc:postgresql://...} — so
 * pointing {@code SPRING_DATASOURCE_URL} straight at it fails at startup
 * with "Driver claims to not accept jdbcUrl".
 *
 * Render Blueprints can only expose a database's connection string (there is
 * no discrete host/user/password property to reference), so this translation
 * is what makes the blueprint self-contained.
 *
 * Runs after Spring has loaded its config files, then adds the translated
 * values at the highest precedence. An explicit SPRING_DATASOURCE_URL always
 * wins and skips this entirely. Docker Compose never sets DATABASE_URL, so
 * its behaviour is unchanged: the jdbc URL in application-docker.properties
 * still applies.
 */
public class RenderDatabaseEnvironmentPostProcessor implements EnvironmentPostProcessor {

    private static final String DATABASE_URL = "DATABASE_URL";
    private static final String SPRING_DATASOURCE_URL = "SPRING_DATASOURCE_URL";
    private static final String SPRING_DATASOURCE_URL_PROPERTY = "spring.datasource.url";
    private static final String PROPERTY_SOURCE_NAME = "renderDatabaseUrl";

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        String raw = environment.getProperty(DATABASE_URL);
        if (raw == null || raw.isBlank()) {
            return;
        }
        // An operator who set SPRING_DATASOURCE_URL explicitly has already
        // done this translation by hand; don't second-guess them.
        if (environment.getSystemEnvironment().containsKey(SPRING_DATASOURCE_URL)) {
            return;
        }

        URI uri;
        try {
            uri = URI.create(raw);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("DATABASE_URL is not a valid URI", ex);
        }

        String scheme = uri.getScheme();
        if (scheme == null || !scheme.startsWith("postgres")) {
            return;
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalStateException("DATABASE_URL has no host component");
        }
        int port = uri.getPort() == -1 ? 5432 : uri.getPort();

        String path = uri.getPath();
        String database = (path == null || path.length() <= 1) ? "" : decode(path.substring(1));

        StringBuilder jdbcUrl = new StringBuilder("jdbc:postgresql://")
                .append(host)
                .append(':')
                .append(port);
        if (!database.isEmpty()) {
            jdbcUrl.append('/').append(database);
        }
        String query = uri.getRawQuery();
        if (query != null && !query.isBlank()) {
            jdbcUrl.append('?').append(query);
        }

        Map<String, Object> overrides = new LinkedHashMap<>();
        overrides.put(SPRING_DATASOURCE_URL_PROPERTY, jdbcUrl.toString());

        String userInfo = uri.getRawUserInfo();
        if (userInfo != null && !userInfo.isBlank()) {
            int separator = userInfo.indexOf(':');
            if (separator > 0) {
                overrides.put("spring.datasource.username", decode(userInfo.substring(0, separator)));
                overrides.put("spring.datasource.password", decode(userInfo.substring(separator + 1)));
            } else {
                overrides.put("spring.datasource.username", decode(userInfo));
            }
        }

        environment.getPropertySources().addFirst(new MapPropertySource(PROPERTY_SOURCE_NAME, overrides));
    }

    private static String decode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
