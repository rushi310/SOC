package com.cybersoc.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.cybersoc.support.AbstractIntegrationTest;
import com.jayway.jsonpath.JsonPath;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/**
 * The published API may grow but must not break clients: every operation, parameter, request field, response status and
 * response field of the recorded OpenAPI document must still exist with the same type, and nothing new may be required.
 */
class OpenApiContractIT extends AbstractIntegrationTest {

    private static final Set<String> METHODS = Set.of("get", "post", "put", "patch", "delete");
    private static final int MAX_DEPTH = 8;

    private final Set<String> breaks = new TreeSet<>();
    private Map<String, Object> before;
    private Map<String, Object> after;

    @Test
    void nothingClientsRelyOnWasRemovedOrChanged() throws Exception {
        String current = mvc.perform(get("/v3/api-docs")).andReturn().getResponse().getContentAsString();
        if (Golden.update("openapi.json", current)) {
            return;
        }
        before = JsonPath.parse(Golden.read("openapi.json")).json();
        after = JsonPath.parse(current).json();
        int operations = 0;
        for (Map.Entry<String, Object> path : map(before.get("paths")).entrySet()) {
            for (Map.Entry<String, Object> op : map(path.getValue()).entrySet()) {
                if (!METHODS.contains(op.getKey())) {
                    continue;
                }
                operations++;
                String name = op.getKey().toUpperCase() + " " + path.getKey();
                Map<String, Object> now = map(map(map(after.get("paths")).get(path.getKey())).get(op.getKey()));
                if (now.isEmpty()) {
                    breaks.add(name + ": operation removed");
                } else {
                    operation(name, map(op.getValue()), now);
                }
            }
        }
        assertThat(operations).as("operations compared").isGreaterThanOrEqualTo(255);
        assertThat(breaks).as("breaking API changes").isEmpty();
    }

    private void operation(String name, Map<String, Object> was, Map<String, Object> now) {
        Map<String, Map<String, Object>> oldParams = params(was);
        Map<String, Map<String, Object>> newParams = params(now);
        oldParams.forEach((key, p) -> {
            Map<String, Object> q = newParams.get(key);
            if (q == null) {
                breaks.add(name + ": parameter " + key + " removed");
            } else {
                if (required(q) && !required(p)) {
                    breaks.add(name + ": parameter " + key + " became required");
                }
                schema(name + " parameter " + key, map(p.get("schema")), map(q.get("schema")), false, 0);
            }
        });
        newParams.forEach((key, q) -> {
            if (!oldParams.containsKey(key) && required(q)) {
                breaks.add(name + ": new required parameter " + key);
            }
        });
        Map<String, Object> oldBody = map(was.get("requestBody"));
        Map<String, Object> newBody = map(now.get("requestBody"));
        if (oldBody.isEmpty() != newBody.isEmpty()) {
            breaks.add(name + ": request body added or removed");
        }
        content(name + " request", oldBody, newBody, true);
        Map<String, Object> responses = map(now.get("responses"));
        map(was.get("responses")).forEach((status, r) -> {
            if (!responses.containsKey(status)) {
                breaks.add(name + ": response " + status + " removed");
            } else {
                content(name + " response " + status, map(r), map(responses.get(status)), false);
            }
        });
    }

    private void content(String where, Map<String, Object> was, Map<String, Object> now, boolean request) {
        Map<String, Object> newContent = map(now.get("content"));
        map(was.get("content")).forEach((type, c) -> {
            if (!newContent.containsKey(type)) {
                breaks.add(where + ": content type " + type + " removed (now " + newContent.keySet() + ")");
            } else {
                schema(where, map(map(c).get("schema")), map(map(newContent.get(type)).get("schema")), request, 0);
            }
        });
    }

    private void schema(String where, Map<String, Object> was, Map<String, Object> now, boolean request, int depth) {
        if (depth > MAX_DEPTH) {
            return;
        }
        Map<String, Object> a = resolve(before, was);
        Map<String, Object> b = resolve(after, now);
        if (!types(a).equals(types(b))) {
            breaks.add(where + ": type " + types(a) + " -> " + types(b));
            return;
        }
        if (a.get("format") != null && !a.get("format").equals(b.get("format"))) {
            breaks.add(where + ": format " + a.get("format") + " -> " + b.get("format"));
        }
        if (a.get("enum") != null && !new TreeSet<>(strings(b.get("enum"))).containsAll(strings(a.get("enum")))) {
            breaks.add(where + ": enum values removed " + a.get("enum") + " -> " + b.get("enum"));
        }
        Set<String> newlyRequired = new TreeSet<>(strings(b.get("required")));
        newlyRequired.removeAll(strings(a.get("required")));
        if (request && !newlyRequired.isEmpty()) {
            breaks.add(where + ": fields became required " + newlyRequired);
        }
        Map<String, Object> newProps = map(b.get("properties"));
        map(a.get("properties")).forEach((field, s) -> {
            if (!newProps.containsKey(field)) {
                breaks.add(where + "." + field + ": field removed");
            } else {
                schema(where + "." + field, map(s), map(newProps.get(field)), request, depth + 1);
            }
        });
        if (a.get("items") != null) {
            schema(where + "[]", map(a.get("items")), map(b.get("items")), request, depth + 1);
        }
        if (a.get("additionalProperties") instanceof Map) {
            schema(where + "{}", map(a.get("additionalProperties")), map(b.get("additionalProperties")), request, depth + 1);
        }
    }

    private static Map<String, Object> resolve(Map<String, Object> doc, Map<String, Object> schema) {
        Object ref = schema.get("$ref");
        if (ref == null) {
            return schema;
        }
        String name = ref.toString().substring(ref.toString().lastIndexOf('/') + 1);
        return map(map(map(doc.get("components")).get("schemas")).get(name));
    }

    /** "type" is a string in OpenAPI 3.0 and may be a list in 3.1; null is not a type change. */
    private static Set<String> types(Map<String, Object> schema) {
        Set<String> result = new TreeSet<>(schema.get("type") instanceof String s ? List.of(s) : strings(schema.get("type")));
        result.remove("null");
        return result;
    }

    private static Map<String, Map<String, Object>> params(Map<String, Object> op) {
        Map<String, Map<String, Object>> result = new TreeMap<>();
        if (op.get("parameters") instanceof List<?> list) {
            list.forEach(p -> result.put(map(p).get("in") + ":" + map(p).get("name"), map(p)));
        }
        return result;
    }

    private static boolean required(Map<String, Object> p) {
        return Boolean.TRUE.equals(p.get("required"));
    }

    private static List<String> strings(Object o) {
        List<String> result = new ArrayList<>();
        if (o instanceof List<?> list) {
            list.forEach(v -> result.add(String.valueOf(v)));
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : Map.of();
    }
}
