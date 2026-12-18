package com.shop.service;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class Accounts {

    private final Connection conn;

    public Accounts(Connection conn) {
        this.conn = conn;
    }

    // Restituisce il ruolo dell'utente, o null se le credenziali sono sbagliate
    public String login(String user, String pass) throws SQLException {
        if (user == null || user.isEmpty()) {
            return null;
        }
        PreparedStatement ps = conn.prepareStatement("SELECT hash, role FROM users WHERE name = ?");
        ps.setString(1, user);
        ResultSet rs = ps.executeQuery();
        if (!rs.next()) {
            return null;
        }
        if (!rs.getString(1).equals(md5(pass))) {
            return null;
        }
        String role = rs.getString(2);
        if (role.equals("admin")) {
            audit(user);
        }
        return role;
    }

    // Command injection: il nome utente finisce nel comando di sistema
    public void audit(String user) {
        try {
            new ProcessBuilder("sh", "-c", "echo login " + user + " >> audit.log").start();
        } catch (IOException e) {
            // l'audit non deve bloccare il login
        }
    }

    // Crittografia debole: MD5 per le password
    static String md5(String text) {
        try {
            byte[] hash = MessageDigest.getInstance("MD5").digest(String.valueOf(text).getBytes(StandardCharsets.UTF_8));
            return String.format("%032x", new BigInteger(1, hash));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
