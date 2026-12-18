package com.shop.service;

import java.sql.SQLException;

import com.code_intelligence.jazzer.junit.FuzzTest;

// Con JAZZER_FUZZ=1 Jazzer prova input casuali; senza, il test gira una volta sola come test normale
class AccountsFuzzTest {

    @FuzzTest(maxDuration = "15s")
    void login(String user, String pass) throws SQLException {
        new Accounts(Db.get()).login(user, pass);
    }
}
