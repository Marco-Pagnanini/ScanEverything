package com.shop.web;

import java.io.IOException;
import java.sql.SQLException;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import com.shop.service.Catalog;
import com.shop.service.Db;

public class BookServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String id = req.getParameter("id");
        try {
            String title = new Catalog(Db.get()).title(id);
            resp.setContentType("text/html");
            resp.getWriter().println("<h1>" + (title == null ? "Not found" : title) + "</h1>");
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
