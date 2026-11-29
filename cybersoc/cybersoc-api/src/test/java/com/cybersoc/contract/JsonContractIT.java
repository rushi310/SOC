package com.cybersoc.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import com.cybersoc.support.AbstractIntegrationTest;
import com.jayway.jsonpath.JsonPath;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MvcResult;

/** What actually travels over the wire (OpenAPI alone does not show serialisation or error handling). */
class JsonContractIT extends AbstractIntegrationTest {

    /** Objects whose keys are data, not fields. */
    private static final Set<String> MAPS = Set.of("details", "config", "keys", "event", "params", "secrets", "inputs",
            "context", "output", "integrationHealth", "tenantData", "telemetryLast24h", "byCriticality", "byType",
            "byEnvironment", "item", "data");
    private static final Map<String, String> QUERY = Map.of(
            "/api/v1/intel/indicators/lookup", "?type=IP_ADDRESS&value=203.0.113.10",
            "/api/v1/users/assignees", "?capability=ALERTS");

    // ---- response shapes --------------------------------------------------------------------

    /**
     * Every GET that returns JSON, called as the seeded platform owner. List items supply the ids for detail endpoints.
     * Fields and JSON types must match the recording; null is ignored because it depends on the data.
     */
    @Test
    void responseShapesAreUnchanged() throws Exception {
        String token = JsonPath.read(login("owner@cybersoc.example", DEMO_PASSWORD).getResponse().getContentAsString(),
                "$.accessToken");
        Map<String, Object> paths = JsonPath.parse(Golden.read("openapi.json")).read("$.paths");
        Map<String, Set<String>> lines = new TreeMap<>();
        for (String path : new TreeSet<>(paths.keySet())) {
            if (!((Map<?, ?>) paths.get(path)).containsKey("get") || path.endsWith("/export")) {
                continue;
            }
            for (String url : concrete(path, token)) {
                MockHttpServletResponse response = call(url, token).getResponse();
                lines.computeIfAbsent(path + " status", k -> new TreeSet<>()).add(String.valueOf(response.getStatus()));
                if (String.valueOf(response.getContentType()).contains("json") && response.getStatus() == 200) {
                    shape(path + " $", JsonPath.parse(response.getContentAsString()).json(), lines);
                }
            }
        }
        String recorded = lines.entrySet().stream().map(e -> e.getKey() + " = " + String.join("|", e.getValue()))
                .collect(Collectors.joining("\n", "", "\n"));
        if (Golden.update("json-shapes.txt", recorded)) {
            return;
        }
        Set<String> breaks = new TreeSet<>();
        for (String line : Golden.read("json-shapes.txt").split("\n")) {
            int at = line.lastIndexOf(" = ");
            String key = line.substring(0, at);
            Set<String> now = lines.get(key);
            if (now == null) {
                breaks.add(key + ": missing");
                continue;
            }
            Set<String> a = new TreeSet<>(Arrays.asList(line.substring(at + 3).split("\\|")));
            Set<String> b = new TreeSet<>(now);
            a.remove("null");
            b.remove("null");
            if (!a.isEmpty() && !b.isEmpty() && !a.equals(b)) {
                breaks.add(key + ": " + a + " -> " + b);
            }
        }
        assertThat(breaks).as("changed JSON responses").isEmpty();
    }

    private List<String> concrete(String path, String token) throws Exception {
        if (!path.contains("{")) {
            return List.of(path + QUERY.getOrDefault(path, ""));
        }
        int at = path.indexOf("/{");
        String rest = path.substring(path.indexOf('}') + 1);
        if (rest.contains("{")) {
            return List.of();
        }
        List<String> urls = new ArrayList<>();
        for (Object item : items(call(path.substring(0, at), token))) {
            Object id = item instanceof Map<?, ?> m ? m.get("id") : null;
            if (id != null && urls.size() < 8) {
                urls.add(path.substring(0, at) + "/" + id + rest);
            }
        }
        return urls;
    }

    private static Collection<?> items(MvcResult result) throws Exception {
        if (result.getResponse().getStatus() != 200) {
            return List.of();
        }
        Object body = JsonPath.parse(result.getResponse().getContentAsString()).json();
        if (body instanceof Map<?, ?> m) {
            body = m.get("content") != null ? m.get("content") : m.get("items");
        }
        return body instanceof Collection<?> c ? c : List.of();
    }

    private MvcResult call(String url, String token) throws Exception {
        return mvc.perform(fromUniqueIp(get(url)).header(HttpHeaders.AUTHORIZATION, bearer(token))).andReturn();
    }

    private static void shape(String at, Object value, Map<String, Set<String>> lines) {
        Set<String> types = lines.computeIfAbsent(at, k -> new TreeSet<>());
        if (value instanceof Map<?, ?> m) {
            types.add("object");
            if (!MAPS.contains(at.substring(at.lastIndexOf('.') + 1))) {
                m.forEach((k, v) -> shape(at + "." + k, v, lines));
            }
        } else if (value instanceof Collection<?> c) {
            types.add("array");
            c.forEach(v -> shape(at + "[]", v, lines));
        } else if (value == null) {
            types.add("null");
        } else if (value instanceof Number) {
            types.add("number");
        } else if (value instanceof Boolean) {
            types.add("boolean");
        } else {
            types.add(value.toString().matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(\\.\\d+)?Z") ? "instant" : "string");
        }
    }

    // ---- requests and errors ----------------------------------------------------------------

    /** Binding, coercion and error answers: easy to change by accident with a new JSON library or framework. */
    @Test
    void requestHandlingIsUnchanged() throws Exception {
        UUID tenant = newTenant();
        String email = newUser(tenant, "SOC_MANAGER");
        String token = accessToken(email);
        String ok = "\"severity\":\"LOW\",\"category\":\"OTHER\"}";
        String incident = "/api/v1/incidents/"
                + idOf(send("POST", "/api/v1/incidents", token, "{\"title\":\"Contract\"," + ok));
        String task = incident + "/tasks/" + idOf(send("POST", incident + "/tasks", token, "{\"title\":\"t\"}"));

        String[][] cases = {
            {"created incident", "POST", "/api/v1/incidents", "{\"title\":\"a\"," + ok},
            {"unknown field", "POST", "/api/v1/incidents", "{\"nope\":1,\"title\":\"a\"," + ok},
            {"unknown enum", "POST", "/api/v1/incidents", "{\"title\":\"a\",\"severity\":\"NOPE\",\"category\":\"OTHER\"}"},
            {"lower-case enum", "POST", "/api/v1/incidents", "{\"title\":\"a\",\"severity\":\"low\",\"category\":\"OTHER\"}"},
            {"enum as number", "POST", "/api/v1/incidents", "{\"title\":\"a\",\"severity\":1,\"category\":\"OTHER\"}"},
            {"empty enum", "POST", "/api/v1/incidents", "{\"title\":\"a\",\"severity\":\"\",\"category\":\"OTHER\"}"},
            {"number for string", "POST", "/api/v1/incidents", "{\"title\":5," + ok},
            {"bad uuid", "POST", "/api/v1/incidents", "{\"title\":\"a\",\"assigneeId\":\"x\"," + ok},
            {"empty uuid", "POST", "/api/v1/incidents", "{\"title\":\"a\",\"assigneeId\":\"\"," + ok},
            {"trailing tokens", "POST", "/api/v1/incidents", "{\"title\":\"a\"," + ok + " {}"},
            {"duplicate key", "POST", "/api/v1/incidents", "{\"title\":\"a\",\"title\":\"b\"," + ok},
            {"array for object", "POST", "/api/v1/incidents", "[]"},
            {"null body", "POST", "/api/v1/incidents", "null"},
            {"empty body", "POST", "/api/v1/incidents", ""},
            {"malformed", "POST", "/api/v1/incidents", "{\"title\":"},
            {"missing fields", "POST", "/api/v1/incidents", "{}"},
            {"blank title", "POST", "/api/v1/incidents", "{\"title\":\" \"," + ok},
            {"null in list", "POST", incident + "/alerts", "{\"alertIds\":[null]}"},
            {"scalar for list", "POST", incident + "/alerts", "{\"alertIds\":\"" + new UUID(0, 1) + "\"}"},
            {"missing primitive", "PATCH", task, "{\"status\":\"IN_PROGRESS\",\"version\":0}"},
            {"null primitive", "PATCH", task, "{\"status\":\"DONE\",\"unassign\":null,\"version\":1}"},
            {"boolean as string", "PATCH", task, "{\"unassign\":\"true\",\"version\":2}"},
            {"stale version", "PATCH", task, "{\"status\":\"OPEN\",\"version\":99}"},
            {"version as string", "POST", incident + "/assign", "{\"version\":\"99\"}"},
            {"version as float", "POST", incident + "/assign", "{\"version\":99.5}"},
            {"date only", "POST", incident + "/tasks", "{\"title\":\"a\",\"dueAt\":\"2030-01-01\"}"},
            {"date with offset", "POST", incident + "/tasks", "{\"title\":\"a\",\"dueAt\":\"2030-01-01T10:00:00+02:00\"}"},
            {"date as epoch seconds", "POST", incident + "/tasks", "{\"title\":\"a\",\"dueAt\":1900000000}"},
            {"page not a number", "GET", "/api/v1/incidents?page=x", null},
            {"size too large", "GET", "/api/v1/incidents?size=5000", null},
            {"negative page", "GET", "/api/v1/incidents?page=-1", null},
            {"unknown sort", "GET", "/api/v1/incidents?sort=nope,asc", null},
            {"unknown enum filter", "GET", "/api/v1/incidents?severity=NOPE", null},
            {"repeated filter", "GET", "/api/v1/incidents?severity=LOW&severity=HIGH", null},
            {"comma filter", "GET", "/api/v1/incidents?severity=LOW,HIGH", null},
            {"bad instant filter", "GET", "/api/v1/alerts?from=yesterday", null},
            {"instant filter", "GET", "/api/v1/alerts?from=2026-01-01T00:00:00Z", null},
            {"bad path uuid", "GET", "/api/v1/incidents/not-a-uuid", null},
            {"unknown id", "GET", "/api/v1/incidents/" + new UUID(0, 1), null},
            {"trailing slash", "GET", "/api/v1/incidents/", null},
            {"unknown path", "GET", "/api/v1/nope", null},
            {"path suffix", "GET", "/api/v1/incidents.json", null},
            {"double slash", "GET", "/api//v1/incidents", null},
            {"encoded dots", "GET", "/api/v1/incidents/%2e%2e/alerts", null},
            {"wrong method", "DELETE", "/api/v1/incidents", null},
            {"missing permission", "GET", "/api/v1/admin/tenants", null},
            {"missing parameter", "GET", "/api/v1/users/assignees", null},
        };
        StringBuilder out = new StringBuilder();
        for (String[] c : cases) {
            out.append(c[0]).append(" -> ").append(answer(send(c[1], c[2], token, c[3]))).append('\n');
        }
        out.append("xml body -> ").append(answer(mvc.perform(fromUniqueIp(request(HttpMethod.POST, "/api/v1/incidents"))
                .header(HttpHeaders.AUTHORIZATION, bearer(token)).contentType(MediaType.APPLICATION_XML).content("<a/>"))
                .andReturn().getResponse())).append('\n');
        out.append("xml accept -> ").append(answer(mvc.perform(fromUniqueIp(get("/api/v1/incidents"))
                .header(HttpHeaders.AUTHORIZATION, bearer(token)).accept(MediaType.APPLICATION_XML))
                .andReturn().getResponse())).append('\n');
        out.append("no token -> ").append(answer(send("GET", "/api/v1/incidents", null, null))).append('\n');
        out.append("bad token -> ").append(answer(send("GET", "/api/v1/incidents", "x.y.z", null))).append('\n');
        out.append("wrong password -> ").append(answer(login(email, "wrong").getResponse())).append('\n');
        MockHttpServletResponse login = login(email, PASSWORD).getResponse();
        out.append("login -> ").append(answer(login)).append('\n');
        login.getHeaders(HttpHeaders.SET_COOKIE).stream().sorted().forEach(c -> out.append("login cookie -> ")
                .append(c.replaceAll("Expires=[^;]+", "Expires=<date>").replaceAll("=[^;<]{25,}", "=<value>")).append('\n'));
        MockHttpServletResponse list = send("GET", "/api/v1/incidents", token, null);
        out.append("headers -> ").append(list.getHeaderNames().stream().map(String::toLowerCase).distinct().sorted().toList())
                .append('\n');
        for (String h : List.of("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
                "Cache-Control", "Permissions-Policy")) {
            out.append(h).append(" -> ").append(list.getHeader(h)).append('\n');
        }
        if (!Golden.update("request-handling.txt", out.toString())) {
            assertThat(out.toString()).isEqualTo(Golden.read("request-handling.txt"));
        }
    }

    private static Object idOf(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(201);
        return JsonPath.read(response.getContentAsString(), "$.id");
    }

    private MockHttpServletResponse send(String method, String url, String token, String body) throws Exception {
        var builder = fromUniqueIp(request(HttpMethod.valueOf(method), URI.create(url)));
        if (token != null) {
            builder.header(HttpHeaders.AUTHORIZATION, bearer(token));
        }
        if (body != null) {
            builder.contentType(MediaType.APPLICATION_JSON).content(body);
        }
        return mvc.perform(builder).andReturn().getResponse();
    }

    /** Status, content type, error code, invalid fields and the top-level keys of the body. */
    private static String answer(MockHttpServletResponse response) throws Exception {
        String body = response.getContentAsString();
        String result = response.getStatus() + " " + response.getContentType();
        if (body.startsWith("{")) {
            Map<String, Object> json = JsonPath.parse(body).json();
            result += " code=" + json.get("code") + " keys=" + new TreeSet<>(json.keySet());
            if (json.get("errors") instanceof List<?> errors) {
                result += " fields=" + errors.stream().map(e -> String.valueOf(((Map<?, ?>) e).get("field"))).sorted().toList();
            }
        }
        return result;
    }
}
