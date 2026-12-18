package com.shop.service;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class CatalogTest {

    @Test
    void titleOfABook() throws Exception {
        assertEquals("Java Security", new Catalog(Db.get()).title("1"));
    }
}
