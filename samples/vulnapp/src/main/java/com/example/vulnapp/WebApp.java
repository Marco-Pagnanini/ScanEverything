package com.example.vulnapp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

// Piccolo server HTTP sopra VulnerableService, da attaccare con ZAP e Strix.
// Ascolta solo su localhost: è vulnerabile apposta.
public class WebApp {

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8099;

        Connection conn = DriverManager.getConnection("jdbc:h2:mem:web;DB_CLOSE_DELAY=-1");
        try (Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(50))");
            st.execute("INSERT INTO users VALUES (1, 'alice'), (2, 'bob')");
        }
        VulnerableService service = new VulnerableService(conn);

        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
        server.createContext("/", ex -> {
            if (!ex.getRequestURI().getPath().equals("/")) {
                send(ex, 404, "Not found");
                return;
            }
            send(ex, 200, "<html><body><h1>Bookshop</h1>"
                    + "<p><a href=\"/user?name=alice\">Is alice a user?</a></p>"
                    + "<p><a href=\"/cover?name=alice.png\">Alice's cover</a></p>"
                    + "</body></html>");
        });
        // SQL injection: il parametro arriva dritto nella query
        server.createContext("/user", ex -> {
            try {
                boolean found = service.userExists(param(ex, "name"));
                send(ex, 200, found ? "User found" : "No such user");
            } catch (SQLException e) {
                send(ex, 500, "Database error: " + e.getMessage());
            }
        });
        // Path traversal: il parametro sceglie il file da leggere
        server.createContext("/cover", ex -> {
            Path file = service.openCover(param(ex, "name")).toPath().normalize();
            if (Files.isRegularFile(file)) {
                send(ex, 200, new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
            } else {
                send(ex, 404, "No cover at " + file);
            }
        });

        server.start();
        System.out.println("Bookshop on http://localhost:" + port);
    }

    private static String param(HttpExchange ex, String name) {
        String query = ex.getRequestURI().getRawQuery();
        if (query == null) {
            return "";
        }
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv[0].equals(name)) {
                return URLDecoder.decode(kv.length > 1 ? kv[1] : "", StandardCharsets.UTF_8);
            }
        }
        return "";
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        String type = body.startsWith("<html") ? "text/html" : "text/plain";
        ex.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
