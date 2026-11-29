package com.cybersoc.contract;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Files the API is compared with. They were recorded on Spring Boot 3.5.16, before the 4.1 upgrade. To accept an
 * INTENDED change, rerun with {@code -DargLine=-Dcontract.update=true} and review the diff of src/test/resources/contract.
 */
final class Golden {

    private static final boolean UPDATE = Boolean.getBoolean("contract.update");
    private static final Path DIR = Path.of("src/test/resources/contract");

    private Golden() {}

    static String read(String name) {
        try {
            return Files.readString(DIR.resolve(name), StandardCharsets.UTF_8).replace("\r\n", "\n");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Writes the file in update mode. Returns true if it was written (there is nothing to compare then). */
    static boolean update(String name, String content) {
        if (!UPDATE) {
            return false;
        }
        try {
            Files.createDirectories(DIR);
            Files.writeString(DIR.resolve(name), content, StandardCharsets.UTF_8);
            return true;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
