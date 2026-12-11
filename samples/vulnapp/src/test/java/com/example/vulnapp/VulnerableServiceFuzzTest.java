package com.example.vulnapp;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;

import com.code_intelligence.jazzer.junit.FuzzTest;

// Con JAZZER_FUZZ=1 Jazzer prova input casuali; senza, il test gira una volta sola come test normale
class VulnerableServiceFuzzTest {

    private static Connection conn;
    private static VulnerableService service;

    @BeforeAll
    static void setUp() throws Exception {
        conn = DriverManager.getConnection("jdbc:h2:mem:fuzz");
        try (Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(50))");
            st.execute("INSERT INTO users VALUES (1, 'alice')");
        }
        service = new VulnerableService(conn);
    }

    @AfterAll
    static void tearDown() throws Exception {
        conn.close();
    }

    @FuzzTest(maxDuration = "30s")
    void userExists(String name) {
        try {
            service.userExists(name);
        } catch (SQLException e) {
            // Un nome strano può dare un errore SQL: non è un problema di per sé
        }
    }
}
