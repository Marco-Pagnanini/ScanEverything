package com.shop.service;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

// Database H2 in memoria, con due libri e un utente
public final class Db {

    private static Connection conn;

    private Db() {
    }

    public static synchronized Connection get() throws SQLException {
        if (conn == null) {
            conn = DriverManager.getConnection("jdbc:h2:mem:shop;DB_CLOSE_DELAY=-1");
            try (Statement st = conn.createStatement()) {
                st.execute("CREATE TABLE IF NOT EXISTS books (id INT PRIMARY KEY, title VARCHAR(100))");
                st.execute("MERGE INTO books VALUES (1, 'Java Security'), (2, 'Software Testing')");
                st.execute("CREATE TABLE IF NOT EXISTS users (name VARCHAR(50) PRIMARY KEY, hash VARCHAR(64), role VARCHAR(10))");
                st.execute("MERGE INTO users VALUES ('alice', '" + Accounts.md5("secret") + "', 'user')");
            }
        }
        return conn;
    }
}
