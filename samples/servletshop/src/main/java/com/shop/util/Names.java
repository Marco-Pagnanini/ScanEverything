package com.shop.util;

public final class Names {

    private Names() {
    }

    // Sanitizzatore debole: toglie "../" una volta sola, "....//" torna "../"
    public static String clean(String name) {
        return name.replace("../", "");
    }
}
