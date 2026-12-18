package com.shop.web;

import java.io.IOException;
import java.io.PrintWriter;
import java.sql.SQLException;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import com.shop.service.Catalog;
import com.shop.service.Db;

public class SearchServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String q = req.getParameter("q");
        resp.setContentType("text/html");
        PrintWriter out = resp.getWriter();
        // XSS: la ricerca torna nella pagina senza escape
        out.println("<p>Results for " + q + "</p>");
        try {
            for (String title : new Catalog(Db.get()).search(q == null ? "" : q)) {
                out.println("<li>" + title + "</li>");
            }
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
