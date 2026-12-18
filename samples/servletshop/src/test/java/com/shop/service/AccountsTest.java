package com.shop.service;

import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

// Solo i casi di errore: il login riuscito e il ramo admin restano scoperti
class AccountsTest {

    @Test
    void noUser() throws Exception {
        assertNull(new Accounts(Db.get()).login(null, "x"));
    }

    @Test
    void unknownUser() throws Exception {
        assertNull(new Accounts(Db.get()).login("bob", "x"));
    }
}
