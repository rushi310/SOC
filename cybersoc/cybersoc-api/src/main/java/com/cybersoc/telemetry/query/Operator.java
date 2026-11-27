package com.cybersoc.telemetry.query;

/** Comparison operators of the telemetry query language. Which ones a field accepts depends on its type. */
public enum Operator {
    EQ("="), NE("!="), GT(">"), GE(">="), LT("<"), LE("<="),
    CONTAINS("contains"), STARTS_WITH("startswith"), ENDS_WITH("endswith"),
    CIDR("cidr"), IN("in"), EXISTS("exists");

    private final String symbol;

    Operator(String symbol) {
        this.symbol = symbol;
    }

    public String symbol() {
        return symbol;
    }
}
