package com.example.vulnapp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

// exportPdf non ha test di proposito: eseguirebbe un comando vero sul sistema
class VulnerableServiceTest {

    private Connection conn;
    private VulnerableService service;

    @BeforeEach
    void setUp() throws Exception {
        conn = DriverManager.getConnection("jdbc:h2:mem:vulnapp");
        try (Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(50))");
            st.execute("INSERT INTO users VALUES (1, 'alice')");
        }
        service = new VulnerableService(conn);
    }

    @AfterEach
    void tearDown() throws Exception {
        conn.close();
    }

    @Test
    void trovaUnUtenteEsistente() throws Exception {
        assertTrue(service.userExists("alice"));
        assertFalse(service.userExists("bob"));
    }

    @Test
    void laSqlInjectionAggiraIlControllo() throws Exception {
        assertTrue(service.userExists("' OR '1'='1"));
    }

    @Test
    void laCopertinaPuoUscireDallaCartella() {
        assertEquals("/var/bookshop/covers/../../../etc/passwd", service.openCover("../../../etc/passwd").getPath());
    }

    @Test
    void md5DaSedici() throws Exception {
        assertEquals(16, service.hashPassword("secret").length);
    }

    // Di proposito non prova 5: PIT mostra che cambiare >= in > passa inosservato
    @Test
    void bloccaDopoTroppiTentativi() {
        assertTrue(service.tooManyAttempts(10));
        assertFalse(service.tooManyAttempts(1));
    }
}
