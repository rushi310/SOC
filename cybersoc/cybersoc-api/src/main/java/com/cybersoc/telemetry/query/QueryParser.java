package com.cybersoc.telemetry.query;

import com.cybersoc.common.domain.ObservableNormalizer;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.telemetry.query.Expr.Cidr;
import com.cybersoc.telemetry.query.TelemetryField.FieldType;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Parser of the telemetry query language (used by hunts and detection rules).
 *
 * <pre>
 * query     := filter ( '|' 'count' 'by' field ( ',' field )* )?
 * filter    := '*' | or
 * or        := and ( 'or' and )*
 * and       := not ( 'and' not )*
 * not       := 'not' not | '(' or ')' | predicate
 * predicate := field op value | field 'in' '(' value ( ',' value )* ')' | field 'exists'
 * op        := '=' | '!=' | '&gt;' | '&gt;=' | '&lt;' | '&lt;=' | 'contains' | 'startswith' | 'endswith' | 'cidr'
 * value     := "quoted string" | bare-word
 * </pre>
 *
 * Keywords are case-insensitive; string comparisons are case-insensitive. Every value is validated for its field's
 * type here, so the compiler and the in-memory matcher only ever see well-formed values. Size limits keep a single
 * query cheap: length, predicates, nesting depth, list values and grouping fields.
 */
public final class QueryParser {

    public static final int MAX_LENGTH = 4000;
    public static final int MAX_PREDICATES = 50;
    public static final int MAX_DEPTH = 10;
    public static final int MAX_LIST_VALUES = 50;
    public static final int MAX_GROUP_FIELDS = 3;
    public static final int MAX_VALUE_LENGTH = 1000;

    private static final Set<String> KEYWORDS =
            Set.of("and", "or", "not", "in", "exists", "contains", "startswith", "endswith", "cidr", "count", "by");

    private enum Kind { WORD, STRING, LPAREN, RPAREN, COMMA, PIPE, OP, EOF }

    private record Token(Kind kind, String text, int position, int length) {
        boolean isKeyword(String keyword) {
            return kind == Kind.WORD && text.equalsIgnoreCase(keyword);
        }
    }

    private final String text;
    private final List<Token> tokens;
    private int index;
    private int predicates;
    private final Set<TelemetryField> fields = EnumSet.noneOf(TelemetryField.class);

    private QueryParser(String text) {
        this.text = text;
        this.tokens = tokenize(text);
    }

    /** Parses and validates a query; throws {@link QueryException} with the position of the first problem. */
    public static ParsedQuery parse(String text) {
        if (text == null || text.isBlank()) {
            throw new QueryException("The query is empty. Use * to match every event", 0, 1);
        }
        if (text.length() > MAX_LENGTH) {
            throw new QueryException("The query is longer than " + MAX_LENGTH + " characters", MAX_LENGTH, 1);
        }
        return new QueryParser(text).query();
    }

    // ---- grammar ---------------------------------------------------------------------

    private ParsedQuery query() {
        Expr filter;
        if (peek().kind() == Kind.WORD && peek().text().equals("*")) {
            next();
            filter = new Expr.All();
        } else {
            filter = or(0);
        }
        List<TelemetryField> groupBy = new ArrayList<>();
        String filterText = text.trim();
        if (peek().kind() == Kind.PIPE) {
            filterText = text.substring(0, peek().position()).trim();
            next();
            expectKeyword("count", "Expected 'count by' after '|'");
            expectKeyword("by", "Expected 'by' after 'count'");
            do {
                Token token = peek();
                TelemetryField field = field(next());
                if (groupBy.contains(field)) {
                    throw error("Field " + field.fieldName() + " is already in the grouping", token);
                }
                groupBy.add(field);
                fields.add(field);
                if (groupBy.size() > MAX_GROUP_FIELDS) {
                    throw error("Group by at most " + MAX_GROUP_FIELDS + " fields", token);
                }
            } while (accept(Kind.COMMA));
        }
        Token end = peek();
        if (end.kind() != Kind.EOF) {
            throw error(end.kind() == Kind.WORD && !isKeyword(end)
                    ? "Expected 'and', 'or' or '|' before '" + end.text() + "'"
                    : "Unexpected '" + end.text() + "'", end);
        }
        return new ParsedQuery(text, filterText, filter, List.copyOf(groupBy), Set.copyOf(fields), predicates);
    }

    private Expr or(int depth) {
        List<Expr> parts = new ArrayList<>(List.of(and(depth)));
        while (peek().isKeyword("or")) {
            next();
            parts.add(and(depth));
        }
        return parts.size() == 1 ? parts.get(0) : new Expr.Or(List.copyOf(parts));
    }

    private Expr and(int depth) {
        List<Expr> parts = new ArrayList<>(List.of(not(depth)));
        while (peek().isKeyword("and")) {
            next();
            parts.add(not(depth));
        }
        return parts.size() == 1 ? parts.get(0) : new Expr.And(List.copyOf(parts));
    }

    private Expr not(int depth) {
        Token token = peek();
        if (token.isKeyword("not")) {
            next();
            return new Expr.Not(not(nested(depth, token)));
        }
        if (token.kind() == Kind.LPAREN) {
            next();
            Expr inner = or(nested(depth, token));
            expect(Kind.RPAREN, "Missing ')'");
            return inner;
        }
        return predicate();
    }

    private int nested(int depth, Token token) {
        if (depth + 1 > MAX_DEPTH) {
            throw error("The query is nested more than " + MAX_DEPTH + " levels deep", token);
        }
        return depth + 1;
    }

    private Expr predicate() {
        Token fieldToken = next();
        TelemetryField field = field(fieldToken);
        fields.add(field);
        if (++predicates > MAX_PREDICATES) {
            throw error("The query has more than " + MAX_PREDICATES + " conditions", fieldToken);
        }
        Token opToken = next();
        Operator operator = operator(opToken, field);
        return switch (operator) {
            case EXISTS -> new Expr.Predicate(field, operator, List.of());
            case IN -> {
                expect(Kind.LPAREN, "Expected '(' after 'in'");
                List<Object> values = new ArrayList<>();
                do {
                    Token valueToken = next();
                    values.add(value(field, Operator.EQ, valueToken));
                    if (values.size() > MAX_LIST_VALUES) {
                        throw error("A list can hold at most " + MAX_LIST_VALUES + " values", valueToken);
                    }
                } while (accept(Kind.COMMA));
                expect(Kind.RPAREN, "Missing ')' after the list");
                yield new Expr.Predicate(field, operator, List.copyOf(values));
            }
            default -> new Expr.Predicate(field, operator, List.of(value(field, operator, next())));
        };
    }

    // ---- fields, operators, values ---------------------------------------------------

    private TelemetryField field(Token token) {
        if (token.kind() == Kind.EOF) {
            throw error("Expected a field name", token);
        }
        if (token.kind() != Kind.WORD || isKeyword(token)) {
            throw error("Expected a field name but found '" + token.text() + "'", token);
        }
        return TelemetryField.byName(token.text())
                .orElseThrow(() -> error("Unknown field '" + token.text() + "'", token));
    }

    private Operator operator(Token token, TelemetryField field) {
        Operator operator = null;
        if (token.kind() == Kind.OP) {
            operator = switch (token.text()) {
                case "=" -> Operator.EQ;
                case "!=" -> Operator.NE;
                case ">" -> Operator.GT;
                case ">=" -> Operator.GE;
                case "<" -> Operator.LT;
                case "<=" -> Operator.LE;
                default -> null;
            };
        } else if (token.kind() == Kind.WORD) {
            for (Operator candidate : Operator.values()) {
                if (candidate.symbol().equalsIgnoreCase(token.text()) && Character.isLetter(candidate.symbol().charAt(0))) {
                    operator = candidate;
                }
            }
        }
        if (operator == null) {
            throw error(token.kind() == Kind.EOF ? "Expected an operator after " + field.fieldName()
                    : "Expected an operator after " + field.fieldName() + " but found '" + token.text() + "'", token);
        }
        if (!field.type().operators().contains(operator)) {
            throw error("'" + operator.symbol() + "' cannot be used with " + field.fieldName() + " ("
                    + field.type().name().toLowerCase() + "). Allowed: " + field.type().operators().stream()
                    .map(Operator::symbol).collect(Collectors.joining(", ")), token);
        }
        return operator;
    }

    private Object value(TelemetryField field, Operator operator, Token token) {
        if (token.kind() != Kind.STRING && (token.kind() != Kind.WORD || isKeyword(token))) {
            throw error(token.kind() == Kind.EOF ? "Expected a value for " + field.fieldName()
                    : "Expected a value for " + field.fieldName() + " but found '" + token.text() + "'", token);
        }
        String raw = token.text();
        if (raw.isEmpty()) {
            throw error("The value is empty", token);
        }
        if (raw.length() > MAX_VALUE_LENGTH) {
            throw error("The value is longer than " + MAX_VALUE_LENGTH + " characters", token);
        }
        return switch (field.type()) {
            case STRING -> raw.toLowerCase(Locale.ROOT);
            case ENUM -> {
                String upper = raw.toUpperCase(Locale.ROOT);
                if (!field.allowedValues().contains(upper)) {
                    throw error("Unknown value '" + raw + "' for " + field.fieldName() + ". Allowed: "
                            + field.allowedValues().stream().map(v -> v.toLowerCase(Locale.ROOT))
                            .collect(Collectors.joining(", ")), token);
                }
                yield upper;
            }
            case NUMBER -> {
                try {
                    long number = Long.parseLong(raw);
                    if (number < 0) {
                        throw error("Expected a number of 0 or more", token);
                    }
                    yield number;
                } catch (NumberFormatException e) {
                    throw error("Expected a whole number for " + field.fieldName() + " but found '" + raw + "'", token);
                }
            }
            case IP -> operator == Operator.CIDR ? cidr(raw, token) : ip(raw, token);
        };
    }

    private String ip(String raw, Token token) {
        try {
            return ObservableNormalizer.normalize(ObservableType.IP_ADDRESS, raw).value();
        } catch (BusinessException e) {
            throw error("'" + raw + "' is not a valid IP address", token);
        }
    }

    private Cidr cidr(String raw, Token token) {
        int slash = raw.indexOf('/');
        if (slash < 0) {
            throw error("Expected a network such as 10.0.0.0/8 but found '" + raw + "'", token);
        }
        String address = ip(raw.substring(0, slash), token);
        byte[] bytes = addressBytes(address);
        int max = bytes.length * 8;
        int prefix;
        try {
            prefix = Integer.parseInt(raw.substring(slash + 1));
        } catch (NumberFormatException e) {
            throw error("Expected a prefix length after '/'", token);
        }
        if (prefix < 0 || prefix > max) {
            throw error("The prefix length must be between 0 and " + max, token);
        }
        for (int bit = prefix; bit < max; bit++) {
            bytes[bit / 8] &= (byte) ~(0x80 >>> (bit % 8));
        }
        String network;
        try {
            network = ObservableNormalizer.normalize(ObservableType.IP_ADDRESS,
                    InetAddress.getByAddress(bytes).getHostAddress()).value();
        } catch (UnknownHostException e) {
            throw error("'" + raw + "' is not a valid network", token);
        }
        return new Cidr(bytes, prefix, network + "/" + prefix);
    }

    /** Bytes of an already-normalised IP literal (no name resolution happens for a literal). */
    static byte[] addressBytes(String normalizedIp) {
        try {
            return InetAddress.getByName(normalizedIp).getAddress();
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("not an IP literal: " + normalizedIp, e);
        }
    }

    // ---- tokens ----------------------------------------------------------------------

    private Token peek() {
        return tokens.get(index);
    }

    private Token next() {
        Token token = tokens.get(index);
        if (token.kind() != Kind.EOF) {
            index++;
        }
        return token;
    }

    private boolean accept(Kind kind) {
        if (peek().kind() == kind) {
            next();
            return true;
        }
        return false;
    }

    private void expect(Kind kind, String message) {
        Token token = next();
        if (token.kind() != kind) {
            throw error(message, token);
        }
    }

    private void expectKeyword(String keyword, String message) {
        Token token = next();
        if (!token.isKeyword(keyword)) {
            throw error(message, token);
        }
    }

    private static boolean isKeyword(Token token) {
        return token.kind() == Kind.WORD && KEYWORDS.contains(token.text().toLowerCase(Locale.ROOT));
    }

    private QueryException error(String message, Token token) {
        return new QueryException(message, Math.min(token.position(), text.length()), token.length());
    }

    private static List<Token> tokenize(String text) {
        List<Token> tokens = new ArrayList<>();
        int i = 0;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
            } else if (c == '(' || c == ')' || c == ',' || c == '|') {
                Kind kind = switch (c) {
                    case '(' -> Kind.LPAREN;
                    case ')' -> Kind.RPAREN;
                    case ',' -> Kind.COMMA;
                    default -> Kind.PIPE;
                };
                tokens.add(new Token(kind, String.valueOf(c), i, 1));
                i++;
            } else if (c == '=' || c == '!' || c == '<' || c == '>') {
                boolean twoChars = i + 1 < text.length() && text.charAt(i + 1) == '=' && c != '=';
                String op = twoChars ? text.substring(i, i + 2) : String.valueOf(c);
                if (op.equals("!")) {
                    throw new QueryException("Expected '!='", i, 1);
                }
                tokens.add(new Token(Kind.OP, op, i, op.length()));
                i += op.length();
            } else if (c == '"') {
                StringBuilder value = new StringBuilder();
                int start = i++;
                boolean closed = false;
                while (i < text.length()) {
                    char ch = text.charAt(i);
                    if (ch == '\\' && i + 1 < text.length() && (text.charAt(i + 1) == '"' || text.charAt(i + 1) == '\\')) {
                        value.append(text.charAt(i + 1));
                        i += 2;
                    } else if (ch == '"') {
                        i++;
                        closed = true;
                        break;
                    } else {
                        value.append(ch);
                        i++;
                    }
                }
                if (!closed) {
                    throw new QueryException("Unterminated string: missing closing \"", start, i - start);
                }
                tokens.add(new Token(Kind.STRING, value.toString(), start, i - start));
            } else {
                int start = i;
                while (i < text.length() && !Character.isWhitespace(text.charAt(i))
                        && "()|,=!<>\"".indexOf(text.charAt(i)) < 0) {
                    i++;
                }
                tokens.add(new Token(Kind.WORD, text.substring(start, i), start, i - start));
            }
        }
        tokens.add(new Token(Kind.EOF, "end of query", text.length(), 1));
        return tokens;
    }
}
