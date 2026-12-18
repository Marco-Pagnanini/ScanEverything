package com.shop.util;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

public final class Covers {

    private static final File BASE = new File("covers");

    private Covers() {
    }

    // Path traversal: il nome, pulito male, sceglie il file da leggere
    public static byte[] read(String name) throws IOException {
        File file = new File(BASE, Names.clean(name));
        if (!file.isFile()) {
            return new byte[0];
        }
        return Files.readAllBytes(file.toPath());
    }
}
