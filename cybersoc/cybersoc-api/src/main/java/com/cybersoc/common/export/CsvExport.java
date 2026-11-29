package com.cybersoc.common.export;

import java.util.List;

/**
 * RFC 4180 CSV with spreadsheet formula injection neutralised: a cell starting with {@code = + - @}, a tab or a carriage
 * return is prefixed with an apostrophe, so opening an export never runs a formula an attacker planted in, say, an alert
 * title. Lines end with CRLF; a UTF-8 BOM lets spreadsheet tools detect the encoding.
 */
public final class CsvExport {

    public static final String BOM = "﻿";

    private CsvExport() {}

    public static String cell(String value) {
        if (value == null) {
            return "";
        }
        String text = value;
        if (!text.isEmpty() && "=+-@\t\r".indexOf(text.charAt(0)) >= 0 && !isNumber(text)) {
            text = "'" + text;
        }
        if (text.contains(",") || text.contains("\"") || text.contains("\n") || text.contains("\r")) {
            text = "\"" + text.replace("\"", "\"\"") + "\"";
        }
        return text;
    }

    public static String row(List<String> cells) {
        StringBuilder line = new StringBuilder();
        for (int i = 0; i < cells.size(); i++) {
            if (i > 0) {
                line.append(',');
            }
            line.append(cell(cells.get(i)));
        }
        return line.append("\r\n").toString();
    }

    /** Negative numbers are data, not formulas. */
    private static boolean isNumber(String text) {
        return text.matches("^-\\d+(\\.\\d+)?$");
    }
}
