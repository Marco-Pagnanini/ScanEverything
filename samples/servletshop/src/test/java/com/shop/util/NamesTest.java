package com.shop.util;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

// Solo il caso felice: PIT mostrerà che il sanitizzatore è testato male
class NamesTest {

    @Test
    void plainNameStaysTheSame() {
        assertEquals("a.png", Names.clean("a.png"));
    }
}
