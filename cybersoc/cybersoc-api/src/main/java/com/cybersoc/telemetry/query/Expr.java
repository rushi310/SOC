package com.cybersoc.telemetry.query;

import java.util.List;

/**
 * Parsed filter of a telemetry query. Values in a {@link Predicate} are already validated and normalised for the
 * field's type: lower-case strings, upper-case enum values, canonical IP addresses, {@link Cidr} networks, longs.
 */
public sealed interface Expr {

    /** Matches every event (the query {@code *}). */
    record All() implements Expr {}

    record And(List<Expr> parts) implements Expr {}

    record Or(List<Expr> parts) implements Expr {}

    record Not(Expr inner) implements Expr {}

    record Predicate(TelemetryField field, Operator operator, List<Object> values) implements Expr {}

    /** A network: canonical address with the host bits cleared, plus the prefix length. */
    record Cidr(byte[] network, int prefix, String text) {}
}
