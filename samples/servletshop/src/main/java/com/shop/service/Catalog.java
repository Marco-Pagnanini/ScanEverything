package com.shop.service;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

public class Catalog {

    private final Connection conn;

    public Catalog(Connection conn) {
        this.conn = conn;
    }

    // SQL injection: l'id finisce dentro la query
    public String title(String id) throws SQLException {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT title FROM books WHERE id = " + id);
        return rs.next() ? rs.getString(1) : null;
    }

    // Query parametrizzata: sicura
    public List<String> search(String q) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT title FROM books WHERE LOWER(title) LIKE ?");
        ps.setString(1, "%" + q.toLowerCase() + "%");
        ResultSet rs = ps.executeQuery();
        List<String> out = new ArrayList<>();
        while (rs.next()) {
            out.add(rs.getString(1));
        }
        return out;
    }
}
