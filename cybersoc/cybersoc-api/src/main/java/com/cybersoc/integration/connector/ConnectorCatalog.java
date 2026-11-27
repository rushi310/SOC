package com.cybersoc.integration.connector;

import com.cybersoc.common.exception.BusinessException;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/** Every connector type the server offers. Only simulated ones are registered (startup fails otherwise). */
@Component
public class ConnectorCatalog {

    private final Map<String, Connector> connectors = new LinkedHashMap<>();

    public ConnectorCatalog(List<Connector> connectors) {
        connectors.stream().sorted(Comparator.comparing(Connector::type)).forEach(c -> {
            if (!c.simulated()) {
                throw new IllegalStateException("Connector " + c.type()
                        + " is not simulated; real connectors need the platform owner's approval and a migration.");
            }
            this.connectors.put(c.type(), c);
        });
    }

    public List<Connector> all() {
        return List.copyOf(connectors.values());
    }

    public Optional<Connector> find(String type) {
        return Optional.ofNullable(connectors.get(type));
    }

    public Connector require(String type) {
        return find(type).orElseThrow(() -> new BusinessException(HttpStatus.BAD_REQUEST, "UNKNOWN_CONNECTOR_TYPE",
                "Unknown connector type '" + type + "'. Only the simulated connectors of the catalog are available."));
    }
}
